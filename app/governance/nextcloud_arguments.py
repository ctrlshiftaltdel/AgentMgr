"""Argument rules shared by the catalog, discovery, submission and relay (#233).

Everything here is a closed list taken from the pinned upstream release.  It
grants nothing and imports only the static tool identifiers.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from app.governance.nextcloud_tool_ids import per_tool_spec

__all__ = [
    "SAFE_PATTERNS",
    "schema_types",
    "scoped_argument_names",
    "scoped_value_names",
]

#: A catalog ``pattern`` is only a lookup key into these constants.  A string
#: from a declaration is never compiled, so an unlisted pattern is refused.
#: Use ``fullmatch``: ``$`` alone would accept a trailing newline.
SAFE_PATTERNS: Mapping[str, re.Pattern[str]] = MappingProxyType(
    {
        "^[1-9][0-9]{0,18}$": re.compile(r"[1-9][0-9]{0,18}"),
        "^[a-z0-9_]+$": re.compile(r"[a-z0-9_]+"),
    }
)

_TYPES = frozenset(
    {"object", "array", "string", "integer", "number", "boolean", "null"}
)
_UNIONS = frozenset(
    {
        frozenset({"string", "null"}),
        frozenset({"integer", "null"}),
        frozenset({"boolean", "null"}),
        frozenset({"string", "integer"}),
        frozenset({"string", "number", "integer"}),
    }
)

#: Upstream business arguments whose names collide with a Hub filter, by exact
#: upstream tool, top-level argument and declared type.
_SCOPED_ARGUMENTS: Mapping[str, tuple[str, str]] = MappingProxyType(
    {
        "talk_read_messages": ("conversation_token", "string"),
        "talk_read_unread": ("conversation_token", "string"),
        "talk_reply": ("conversation_token", "string"),
        "talk_attach_file": ("conversation_token", "string"),
        "talk_quote_file": ("conversation_token", "string"),
        "talk_send_batch": ("conversation_token", "string"),
        "tables_share_node": ("permissions", "object"),
        "deck_followup_cards": ("assignee", "string"),
        "mcp_guide": ("tool", "string"),
    }
)
_VALUE_TYPES: Mapping[str, type] = MappingProxyType({"string": str, "object": Mapping})


def schema_types(schema: Any) -> tuple[str, ...] | None:
    """The allowed types of a schema node, or ``None`` if unsupported."""

    kind = schema.get("type") if isinstance(schema, Mapping) else None
    if isinstance(kind, str):
        return (kind,) if kind in _TYPES else None
    if (
        isinstance(kind, (list, tuple))
        and all(isinstance(item, str) for item in kind)
        and len(set(kind)) == len(kind)
        and frozenset(kind) in _UNIONS
    ):
        return tuple(kind)
    return None


def _scoped_entry(capability: str) -> tuple[str, str] | None:
    spec = per_tool_spec(capability)
    return _SCOPED_ARGUMENTS.get(spec.upstream_tool_name) if spec else None


def scoped_argument_names(capability: str, schema: Any) -> frozenset[str]:
    """Top-level names this per-tool contract may declare despite a Hub filter.

    The caller must already have matched the catalog row to its pinned identity
    (``per_tool_row_matches``).  Shared and unknown capabilities get nothing.
    """

    entry = _scoped_entry(capability)
    if entry is None:
        return frozenset()
    name, kind = entry
    properties = schema.get("properties") if isinstance(schema, Mapping) else None
    child = properties.get(name) if isinstance(properties, Mapping) else None
    return frozenset({name}) if schema_types(child) == (kind,) else frozenset()


def scoped_value_names(
    capability: str, arguments: Mapping[str, Any]
) -> frozenset[str]:
    """The same exemption for stored arguments, checked by value type."""

    entry = _scoped_entry(capability)
    if entry is None:
        return frozenset()
    name, kind = entry
    if not isinstance(arguments.get(name), _VALUE_TYPES[kind]):
        return frozenset()
    return frozenset({name})
