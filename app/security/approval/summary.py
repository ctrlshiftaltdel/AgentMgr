"""待决定任务的「操作摘要」投影（受信页面展示用；不展示凭据）。

数据来源是待决定任务的持久化事实（``Task.requested_capabilities`` 与
``Task.payload``）——即预览阶段固化进任务、被 payload 哈希覆盖的调用载荷；
页面不重新调用上游、不读取任何与任务无关的数据。

展示字段
--------

* **工具名**：载荷中的上游工具名（``tool`` / ``tool_name`` / ``upstream_tool``，
  或嵌套 ``upstream_call`` / ``call`` / ``mcp_call`` / ``gate_preview`` 映射内的
  ``tool`` 等）；
* **操作类别**：载荷中的 ``operation``，否则从能力标识推导（取 ``@`` 前最后一段，
  如 ``nextcloud.files.delete@1.4.0`` → ``delete``）；
* **参数摘要**：载荷中的 ``arguments`` / ``args`` / ``params`` / ``parameters``
  （或嵌套调用映射内同名键）逐项摘要；`#113` 如需自定义，可放
  ``payload["gate_preview"] = {"tool": ..., "operation": ..., "parameters": {...}}``。

脱敏与上限（页面绝不展示凭据或无限内容）
----------------------------------------

* 键名命中敏感词（token / secret / password / credential / auth / cookie /
  session / signature / verifier / private / key / ``plan_state`` 等）时，
  值一律显示为占位符（``plan_state`` 显示「（已提供，不展示）」）；
* 例外是发送对象（会话、收件人、参与人等）：仅对
  :mod:`app.governance.nextcloud_targets` 核实过工具与能力的调用，完整列在
  ``targets`` 中，不截断、不省略。无法完整展示时
  ``targets_unpresentable`` 为真，页面不得提供批准或确认入口；
* 字符串值压成单行并截断到 80 字符；列表 / 映射只展示条目数与少量标量或键名；
* 最多展示 12 个参数，其余只计数；键名截断到 48 字符；
* 模板侧仍启用 Jinja 自动转义，本模块不生成 HTML。
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from app.governance.nextcloud_targets import DecisionTargets, decision_targets
from app.tasks.models import Task

__all__ = [
    "MAX_PARAMETERS_SHOWN",
    "TARGETS_REFUSED_DETAIL",
    "TARGETS_REFUSED_HEADING",
    "OperationSummary",
    "build_operation_summary",
]

TARGETS_REFUSED_HEADING = "无法完整展示发送对象"
TARGETS_REFUSED_DETAIL = (
    "该操作的发送对象过多或无法准确展示，本页不接受批准或确认。"
    "请缩小发送范围后重新发起。"
)
_SEE_TARGETS = "见「发送对象」"

#: 页面最多展示的参数条数。
MAX_PARAMETERS_SHOWN = 12

_MAX_KEY_LENGTH = 48
_MAX_VALUE_LENGTH = 80
_SENSITIVE_KEY = re.compile(
    r"(?i)(token|secret|passw|pwd|credential|auth|cookie|session|signature|"
    r"verifier|private|plan_state|(?:^|[_-])keys?(?:$|[_-]))"
)
_NESTED_CALL_KEYS = ("upstream_call", "call", "mcp_call", "gate_preview", "preview")
_TOOL_KEYS = ("tool", "tool_name", "upstream_tool", "name")
_ARGUMENT_KEYS = ("arguments", "args", "params", "parameters")
_OPERATION_KEYS = ("operation", "operation_category", "category")


@dataclass(frozen=True)
class OperationSummary:
    """脱敏后的操作摘要（直接交给模板渲染）。"""

    tool_name: str | None
    operation_category: str | None
    capability: str | None
    parameters: tuple[tuple[str, str], ...] = field(repr=False)
    omitted_parameters: int
    #: 仅供受信决策页渲染；不进 repr，避免随异常或日志带出。
    targets: tuple[tuple[str, tuple[str, ...]], ...] = field(default=(), repr=False)
    targets_unpresentable: bool = False


def _text(value: str, limit: int) -> str:
    cleaned = " ".join(value.split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def _mapping_sources(payload: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    sources: list[Mapping[str, Any]] = [payload]
    for key in _NESTED_CALL_KEYS:
        nested = payload.get(key)
        if isinstance(nested, Mapping):
            sources.append(nested)
    return sources


def _first_text(sources: list[Mapping[str, Any]], keys: tuple[str, ...]) -> str | None:
    for source in sources:
        for key in keys:
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                return _text(value, _MAX_VALUE_LENGTH)
    return None


def _first_mapping(
    sources: list[Mapping[str, Any]], keys: tuple[str, ...]
) -> Mapping[str, Any] | None:
    for source in sources:
        for key in keys:
            value = source.get(key)
            if isinstance(value, Mapping):
                return value
    return None


def _operation_from_capability(capability: str | None) -> str | None:
    if not capability:
        return None
    name = capability.split("@", 1)[0].strip()
    if not name:
        return None
    parts = [part for part in name.split(".") if part]
    if not parts:
        return None
    return _text(parts[-1], _MAX_KEY_LENGTH)


from decimal import Decimal, InvalidOperation


_PRIORITY_ITEM_KEYS: tuple[str, ...] = (
    "amount",
    "tax_amount",
    "currency",
    "expense_date",
    "category_id",
    "description",
)


def _is_hub_task(task: Task) -> bool:
    raw_sla = getattr(task, "sla", None)
    sla = raw_sla if isinstance(raw_sla, Mapping) else {}
    if sla.get("decision_auth_source") == "hub":
        return True
    raw_result = getattr(task, "result", None)
    result = raw_result if isinstance(raw_result, Mapping) else {}
    return isinstance(result.get("hub_authorization"), Mapping)


def _authoritative_tool_name(task: Task, capability: str | None) -> str | None:
    binding = getattr(task, "tool_contract_binding", None)
    if isinstance(binding, Mapping):
        bound_id = binding.get("tool_contract_id")
        if isinstance(bound_id, str) and bound_id.strip():
            return _text(bound_id, _MAX_VALUE_LENGTH)
    raw_tool_contract_id = getattr(task, "tool_contract_id", None)
    if isinstance(raw_tool_contract_id, str) and raw_tool_contract_id.strip():
        return _text(raw_tool_contract_id, _MAX_VALUE_LENGTH)
    if capability:
        base = capability.split("@", 1)[0].strip()
        if base:
            return _text(base, _MAX_VALUE_LENGTH)
    return None


def _sum_mapping_amounts(items: list[Mapping[str, Any]]) -> Decimal | None:
    total = Decimal("0")
    found = False
    for item in items:
        raw = item.get("amount")
        if raw is None or isinstance(raw, bool):
            continue
        try:
            total += Decimal(str(raw).strip())
            found = True
        except (InvalidOperation, ValueError):
            continue
    return total if found else None


def _summarize_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _text(str(value), _MAX_VALUE_LENGTH)
    if isinstance(value, str):
        return _text(value, _MAX_VALUE_LENGTH) if value.strip() else "（空）"
    if isinstance(value, (list, tuple)):
        count = len(value)
        scalars = [
            item
            for item in value[:3]
            if isinstance(item, (str, int, float, bool)) or item is None
        ]
        if len(scalars) == count and count > 0:
            rendered = ", ".join(_summarize_value(item) for item in scalars)
            return _text(f"[共 {count} 项: {rendered}]", _MAX_VALUE_LENGTH * 2)
        all_mappings = [item for item in value if isinstance(item, Mapping)]
        if len(all_mappings) == count and count > 0:
            total_amount = _sum_mapping_amounts(all_mappings)
            total_prefix = (
                f", 合计 amount={total_amount}" if total_amount is not None else ""
            )
            previews: list[str] = []
            for item in all_mappings[:3]:
                ordered_keys: list[str] = []
                for pkey in _PRIORITY_ITEM_KEYS:
                    if pkey in item:
                        ordered_keys.append(pkey)
                for k in item.keys():
                    ks = str(k)
                    if ks not in ordered_keys:
                        ordered_keys.append(ks)
                parts: list[str] = []
                for k in ordered_keys:
                    if _SENSITIVE_KEY.search(k):
                        continue
                    v = item.get(k)
                    if isinstance(v, (str, int, float, bool)):
                        parts.append(f"{_text(k, 20)}={_text(str(v), 24)}")
                    if len(parts) >= 4:
                        break
                if parts:
                    previews.append("{" + ", ".join(parts) + "}")
            if previews:
                suffix = ", …" if count > len(previews) else ""
                return _text(
                    f"[共 {count} 项{total_prefix}: {'; '.join(previews)}{suffix}]",
                    _MAX_VALUE_LENGTH * 3,
                )
        return f"[共 {count} 项]"
    if isinstance(value, Mapping):
        keys = list(value.keys())[:5]
        rendered_keys = ", ".join(
            (
                f"{_text(str(key), 24)}=（已提供，不展示）"
                if "plan_state" in str(key)
                else f"{_text(str(key), 24)}=（已隐藏）"
            )
            if _SENSITIVE_KEY.search(str(key))
            else _text(str(key), 24)
            for key in keys
        )
        suffix = "…" if len(value) > len(keys) else ""
        return f"{{共 {len(value)} 个字段: {rendered_keys}{suffix}}}"
    return f"<{type(value).__name__}>"


def _parameter_rows(parameters: Mapping[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for raw_key, value in parameters.items():
        key = _text(str(raw_key), _MAX_KEY_LENGTH)
        if _SENSITIVE_KEY.search(str(raw_key)):
            placeholder = "（已提供，不展示）" if "plan_state" in str(raw_key) else "（已隐藏）"
            rows.append((key, placeholder))
        else:
            rows.append((key, _summarize_value(value)))
    return rows


def build_operation_summary(task: Task) -> OperationSummary:
    """从任务事实构造页面展示用的 :class:`OperationSummary`。"""
    payload = task.payload if isinstance(task.payload, Mapping) else {}
    capabilities = list(task.requested_capabilities or [])
    capability = capabilities[0] if capabilities else None
    auth_tool = _authoritative_tool_name(task, capability)
    # Read exactly what will be sent: the top-level call stored with the task.
    targets = (
        decision_targets(
            capability=capability,
            tool_name=payload.get("tool_name"),
            arguments=payload.get("arguments"),
        )
        if len(capabilities) == 1
        else DecisionTargets()
    )

    if _is_hub_task(task):
        # Hub tasks MUST render authoritative server-side metadata and the full
        # persisted payload so untrusted client keys can never spoof tool names
        # or hide sibling financial fields behind decoy wrappers.
        tool_name = auth_tool
        operation = _operation_from_capability(capability)
        rows = _parameter_rows(payload) if payload else []
    else:
        sources = _mapping_sources(payload)
        tool_name = _first_text(sources, _TOOL_KEYS) or auth_tool
        operation = _first_text(sources, _OPERATION_KEYS) or _operation_from_capability(
            capability
        )
        parameters = _first_mapping(sources, _ARGUMENT_KEYS)
        if parameters is not None:
            rows = _parameter_rows(parameters)
        else:
            summary_text = _first_text(
                sources, ("parameter_summary", "parameters_summary")
            )
            if summary_text:
                rows = [("摘要", summary_text)]
            elif payload:
                rows = _parameter_rows(payload)
            else:
                rows = []

    if targets.fields:
        rows = [
            (key, _SEE_TARGETS if key in targets.argument_names else value)
            for key, value in rows
        ]
    omitted = max(0, len(rows) - MAX_PARAMETERS_SHOWN)
    return OperationSummary(
        tool_name=tool_name,
        operation_category=operation,
        capability=_text(capability, _MAX_VALUE_LENGTH) if capability else None,
        parameters=tuple(rows[:MAX_PARAMETERS_SHOWN]),
        omitted_parameters=omitted,
        targets=targets.fields,
        targets_unpresentable=not targets.presentable,
    )
