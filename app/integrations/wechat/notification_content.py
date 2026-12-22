"""治理通知内容白名单、构造断言与文本模板（Issue #115，ADR-011 §3.8）。

通知只允许携带**白名单项**：任务号、门禁类型（以及 ``gate_decided`` 的
已决定/已拒绝结果）、操作类别（来自受校验的 ``capability``）与受信页面链接。
``summary`` / ``tool_name`` / ``payload_hash`` / ``status`` / ``ttl_seconds`` /
``expires_at`` / ``reason_code`` 以及任何未知键（``filename``、``arguments``、
``token``、``employee_name`` 等）都不会被读取，更不会进入通知、审计或日志。

构造断言：:class:`NotificationContent` 的构造函数逐字段校验（任务号形态、门禁
闭集、结果闭集、操作类别形态、确认号形态、受信链接与按 ``task_id`` /
``confirmation_id`` 重算的
:func:`app.security.approval.links.trusted_decision_path` 一致）；任一白名单字段
不合法即抛 :class:`NotificationContentError`，绝不「清洗后发送」。
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from app.security.approval.links import trusted_decision_path

__all__ = [
    "CONTENT_INVALID_CODE",
    "GATE_APPROVAL_REQUIRED",
    "GATE_CONFIRMATION_REQUIRED",
    "GATE_DECIDED",
    "GATE_EVENT_TYPES",
    "NotificationContent",
    "NotificationContentError",
    "build_notification_content",
    "is_valid_task_id",
    "notification_projection",
    "render_notification_text",
]

GATE_CONFIRMATION_REQUIRED = "governance.confirmation_required"
GATE_APPROVAL_REQUIRED = "governance.approval_required"
GATE_DECIDED = "governance.gate_decided"

#: 投递 Worker 唯一认领的事件类型；其它类型保持 ``pending`` 不动。
GATE_EVENT_TYPES = frozenset(
    {GATE_CONFIRMATION_REQUIRED, GATE_APPROVAL_REQUIRED, GATE_DECIDED}
)

#: 内容构造失败时的稳定码。
CONTENT_INVALID_CODE = "notification_content_invalid"

#: 与 ``app.tasks.models`` / ``app.security.approval.links`` 相同的形态。
_TASK_ID_PATTERN = r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_CONFIRMATION_ID_PATTERN = r"^conf_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
#: 能力标识形态：``<ns>.<module>.<op>@<major>.<minor>.<patch>``（可多段）。
_CAPABILITY_PATTERN = (
    r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*@[0-9]+\.[0-9]+\.[0-9]+$"
)
#: 操作类别形态（至少 ``<module>.<operation>`` 两段）。
_OPERATION_PATTERN = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$"

_GATES = frozenset({"confirmation", "approval", "execution"})
_RESULTS = frozenset({"decided", "rejected"})

_GATE_LABELS = {
    "confirmation": "确认",
    "approval": "审批",
    "execution": "执行",
}
_RESULT_LABELS = {"decided": "已决定", "rejected": "已拒绝"}

_HEADER = "【AgentMgr 治理通知】"
_BOILERPLATE = (
    "说明：以上链接仅用于打开受信治理页面，本身不构成授权；"
    "页面上的决定需完成 Nextcloud 身份核验。\n"
    "在微信中回复“同意”等文字不会生效。"
)


class NotificationContentError(ValueError):
    """通知内容白名单断言失败（稳定码 ``notification_content_invalid``）。"""

    code = CONTENT_INVALID_CODE

    def __init__(self) -> None:
        # 不带任何原始字段值：构造失败也不泄漏输入内容。
        super().__init__(CONTENT_INVALID_CODE)


def _valid_str(value: object, pattern: str) -> bool:
    if not isinstance(value, str):
        return False
    return re.fullmatch(pattern, value) is not None


def is_valid_task_id(value: object) -> bool:
    """Whether ``value`` is a valid task number (no whitespace/control chars)."""
    return _valid_str(value, _TASK_ID_PATTERN)


def _trusted_path(
    task_id: str, *, confirmation_id: str | None = None
) -> str:
    """Call :func:`trusted_decision_path`, mapping its ``ValueError`` fail-closed."""
    try:
        return trusted_decision_path(task_id, confirmation_id=confirmation_id)
    except ValueError:
        raise NotificationContentError() from None


def _expected_trusted_path(
    *,
    event_type: str,
    task_id: str,
    gate: str,
    result: str | None,
    confirmation_id: str | None,
) -> str:
    """Recompute the trusted-page path for a whitelisted event shape."""
    if event_type == GATE_CONFIRMATION_REQUIRED:
        if gate != "confirmation" or confirmation_id is None:
            raise NotificationContentError()
        return _trusted_path(task_id, confirmation_id=confirmation_id)
    if event_type == GATE_APPROVAL_REQUIRED:
        if gate != "approval" or confirmation_id is not None:
            raise NotificationContentError()
        return _trusted_path(task_id)
    if event_type == GATE_DECIDED:
        if result not in _RESULTS:
            raise NotificationContentError()
        if result == "rejected":
            # The connector's rejection payload always points at the task page
            # without a confirmation query parameter (even when a
            # ``confirmation_id`` is recorded alongside).
            return _trusted_path(task_id)
        if gate == "confirmation":
            if confirmation_id is None:
                raise NotificationContentError()
            return _trusted_path(task_id, confirmation_id=confirmation_id)
        if gate == "approval":
            if confirmation_id is not None:
                raise NotificationContentError()
            return _trusted_path(task_id)
        raise NotificationContentError()
    raise NotificationContentError()


def _has_control_or_whitespace(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _absolute_link_matches(url: str, expected_path: str) -> bool:
    """Whether ``url`` is a safe absolute http(s) trusted-page URL for the path."""
    if _has_control_or_whitespace(url):
        return False
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
    except ValueError:
        return False
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    if not parsed.netloc or not host:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if "@" in parsed.netloc:
        return False
    if parsed.fragment:
        return False
    path_and_query = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return path_and_query == expected_path


@dataclass(frozen=True)
class NotificationContent:
    """Validated, whitelisted notification content (constructor enforces it all).

    Fields are derived only from validated payload values; every violation raises
    :class:`NotificationContentError` instead of being sanitised.
    """

    event_type: str
    task_id: str
    gate: str
    result: str | None
    operation: str | None
    confirmation_id: str | None
    link: str

    def __post_init__(self) -> None:
        if self.event_type not in GATE_EVENT_TYPES:
            raise NotificationContentError()
        if not is_valid_task_id(self.task_id):
            raise NotificationContentError()
        if self.gate not in _GATES:
            raise NotificationContentError()
        if self.event_type == GATE_DECIDED:
            if self.result not in _RESULTS:
                raise NotificationContentError()
        elif self.result is not None:
            raise NotificationContentError()
        if self.operation is not None and not _valid_str(
            self.operation, _OPERATION_PATTERN
        ):
            raise NotificationContentError()
        if self.confirmation_id is not None and not _valid_str(
            self.confirmation_id, _CONFIRMATION_ID_PATTERN
        ):
            raise NotificationContentError()
        expected_path = _expected_trusted_path(
            event_type=self.event_type,
            task_id=self.task_id,
            gate=self.gate,
            result=self.result,
            confirmation_id=self.confirmation_id,
        )
        link = self.link
        if not isinstance(link, str) or not link:
            raise NotificationContentError()
        if _has_control_or_whitespace(link):
            raise NotificationContentError()
        try:
            parsed = urlsplit(link)
        except ValueError:
            raise NotificationContentError() from None
        if parsed.scheme or parsed.netloc:
            if not _absolute_link_matches(link, expected_path):
                raise NotificationContentError()
        elif link != expected_path:
            raise NotificationContentError()


def _operation_from_capability(value: Any) -> str | None:
    """Extract ``<module>.<operation>`` from a valid capability, else ``None``.

    Invalid or absent capabilities never reject the notification and are never
    echoed: the operation line is simply omitted.
    """
    if not isinstance(value, str) or not _valid_str(value, _CAPABILITY_PATTERN):
        return None
    base = value.split("@", 1)[0]
    segments = base.split(".")
    if len(segments) < 2:
        return None
    operation = ".".join(segments[1:])
    if not _valid_str(operation, _OPERATION_PATTERN):
        return None
    return operation


def _required_str(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str):
        raise NotificationContentError()
    return value


def build_notification_content(
    event_type: str, payload: Mapping[str, Any]
) -> NotificationContent:
    """Build validated content from a gate event payload.

    Only whitelisted keys are read. A present-but-invalid whitelisted field
    (``task_id``, ``gate``, ``result``, ``confirmation_id``, ``decision_path``)
    rejects the whole notification. ``capability`` and ``decision_url`` follow
    the documented fallbacks (omit the operation line / show the validated
    relative path) rather than being echoed.
    """
    if event_type not in GATE_EVENT_TYPES or not isinstance(payload, Mapping):
        raise NotificationContentError()

    task_id = _required_str(payload, "task_id")
    gate = _required_str(payload, "gate")
    if event_type == GATE_DECIDED:
        result: str | None = _required_str(payload, "result")
    else:
        result = None

    raw_confirmation = payload.get("confirmation_id")
    if raw_confirmation is None:
        confirmation_id: str | None = None
    elif isinstance(raw_confirmation, str):
        confirmation_id = raw_confirmation
    else:
        raise NotificationContentError()

    decision_path = _required_str(payload, "decision_path")
    operation = _operation_from_capability(payload.get("capability"))

    content = NotificationContent(
        event_type=event_type,
        task_id=task_id,
        gate=gate,
        result=result,
        operation=operation,
        confirmation_id=confirmation_id,
        link=decision_path,
    )
    # ``decision_path`` itself must equal the recomputed trusted relative path
    # (not merely be an absolute URL with a matching path).
    expected_path = _expected_trusted_path(
        event_type=event_type,
        task_id=task_id,
        gate=gate,
        result=result,
        confirmation_id=confirmation_id,
    )
    if decision_path != expected_path:
        raise NotificationContentError()
    raw_url = payload.get("decision_url")
    if isinstance(raw_url, str) and _absolute_link_matches(raw_url, content.link):
        content = replace(content, link=raw_url)
    return content


def notification_projection(content: NotificationContent) -> dict[str, Any]:
    """The only payload persisted in ``notifications.payload`` (whitelist)."""
    payload: dict[str, Any] = {
        "task_id": content.task_id,
        "gate": content.gate,
        "link": content.link,
    }
    if content.result is not None:
        payload["result"] = content.result
    if content.operation is not None:
        payload["operation"] = content.operation
    return payload


def render_notification_text(content: NotificationContent) -> str:
    """Render the fixed-template WeChat text (whitelist + fixed boilerplate)."""
    gate_label = _GATE_LABELS[content.gate]
    if content.result is not None:
        gate_line = f"{gate_label}（{_RESULT_LABELS[content.result]}）"
    else:
        gate_line = gate_label
    lines = [
        _HEADER,
        f"任务：{content.task_id}",
        f"门禁：{gate_line}",
    ]
    if content.operation is not None:
        lines.append(f"操作类别：{content.operation}")
    lines.append(f"受信页面：{content.link}")
    lines.append("")
    lines.append(_BOILERPLATE)
    return "\n".join(lines)
