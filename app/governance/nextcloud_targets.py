"""Send targets that a person must see in full before deciding (#233).

A closed list per pinned upstream tool.  Values returned here are for the
trusted decision pages only: never put them in MCP results, logs, audit events
or model input.  It grants nothing.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool
from app.governance.nextcloud_tool_map import TOOL_MAPPINGS

__all__ = [
    "MAX_DECISION_TARGETS",
    "MAX_TARGET_LENGTH",
    "DecisionTargets",
    "decision_targets",
]

#: The largest mail the pinned upstream accepts (50 each of to, cc, bcc).
MAX_DECISION_TARGETS = 150
MAX_TARGET_LENGTH = 512

_CONVERSATION = ("conversation_token",)
_MAIL = ("to", "cc", "bcc")

_TARGET_ARGUMENTS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "talk_reply": _CONVERSATION,
        "talk_attach_file": _CONVERSATION,
        "talk_quote_file": _CONVERSATION,
        "talk_send_batch": _CONVERSATION,
        "talk_read_messages": _CONVERSATION,
        "talk_read_unread": _CONVERSATION,
        "talk_message_user": ("user",),
        "talk_create_group": ("participants",),
        "mail_send_message": _MAIL,
        "mail_create_draft": _MAIL,
        "calendar_create_event": ("attendees",),
        "calendar_update_event": ("attendees",),
        "routines_create_meeting": ("participants",),
        "routines_create_mail_card": ("assignees",),
        "deck_create_card": ("assignees",),
        "deck_edit_card": ("assign", "unassign"),
        "files_share": ("with",),
        "files_unshare": ("with",),
        "polls_add_share": ("recipient",),
        "tables_share_node": ("recipient",),
        "collectives_add_member": ("id",),
        "collectives_remove_member": ("member_id",),
        "collectives_set_member_level": ("member_id",),
        "availability_set_absence": ("replacement_user_id",),
    }
)

#: Targets that are objects, with the only members the upstream declares.
_OBJECT_MEMBERS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "polls_add_share": (
            "user_id",
            "group_id",
            "email_address",
            "display_name",
            "contact_id",
        ),
        "tables_share_node": ("type", "id"),
    }
)


def _tool_capabilities() -> Mapping[str, frozenset[str]]:
    result: dict[str, frozenset[str]] = {}
    for entry in TOOL_MAPPINGS:
        tool = entry.upstream_tool_name
        if tool not in _TARGET_ARGUMENTS:
            continue
        names = {entry.capability, entry.preview_capability}
        # files_share / files_unshare may be governed by either grant key.
        for grant in entry.grant_any_of or ():
            prefix = f"nextcloud.{entry.module}.{grant}"
            names.add(f"{prefix}@{entry.upstream_version}")
            names.add(f"{prefix}.preview@{entry.upstream_version}")
        for preview in (False, True):
            spec = per_tool_spec_for_tool(tool, preview=preview)
            if spec is not None:
                names.add(spec.capability)
        result[tool] = frozenset(name for name in names if name)
    return MappingProxyType(result)


_CAPABILITIES = _tool_capabilities()


@dataclass(frozen=True)
class DecisionTargets:
    """``fields`` is complete when ``presentable``, otherwise empty."""

    verified: bool = False
    presentable: bool = True
    argument_names: frozenset[str] = frozenset()
    fields: tuple[tuple[str, tuple[str, ...]], ...] = field(default=(), repr=False)


def _showable(value: Any) -> bool:
    """Exact on an HTML page: bounded text without invisible characters."""

    return (
        isinstance(value, str)
        and len(value) <= MAX_TARGET_LENGTH
        and not any(
            unicodedata.category(char)[0] == "C"
            or unicodedata.category(char) in ("Zl", "Zp")
            for char in value
        )
    )


def _entries(
    tool_name: str, name: str, value: Any
) -> list[tuple[str, list[Any]]] | None:
    members = _OBJECT_MEMBERS.get(tool_name)
    if members is not None:
        if not isinstance(value, Mapping) or not set(value) <= set(members):
            return None
        return [(f"{name}.{key}", [value[key]]) for key in members if key in value]
    if isinstance(value, (list, tuple)):
        return [(name, list(value))]
    return [(name, [value])]


def decision_targets(
    *, capability: Any, tool_name: Any, arguments: Any
) -> DecisionTargets:
    """Collect every send target of one call, or mark it not presentable.

    A listed tool whose capability does not match the pinned identity is never
    shown, and is not presentable while it carries a target.
    """

    if not isinstance(tool_name, str) or not isinstance(arguments, Mapping):
        return DecisionTargets()
    names = tuple(
        name
        for name in _TARGET_ARGUMENTS.get(tool_name, ())
        if arguments.get(name) is not None
    )
    if not names:
        return DecisionTargets()
    if not isinstance(capability, str) or capability not in _CAPABILITIES.get(
        tool_name, ()
    ):
        return DecisionTargets(presentable=False)

    refused = DecisionTargets(
        verified=True, presentable=False, argument_names=frozenset(names)
    )
    fields: list[tuple[str, tuple[str, ...]]] = []
    total = 0
    for name in names:
        entries = _entries(tool_name, name, arguments[name])
        if entries is None:
            return refused
        for label, values in entries:
            total += len(values)
            if total > MAX_DECISION_TARGETS or not all(map(_showable, values)):
                return refused
            if values:
                fields.append((label, tuple(values)))
    return DecisionTargets(
        verified=True, argument_names=frozenset(names), fields=tuple(fields)
    )
