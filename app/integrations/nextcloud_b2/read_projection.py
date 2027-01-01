"""Per-tool MCP projection of Nextcloud read results (#229).

Default deny.  Every read tool has an explicit entry, and only the fields
listed there leave the trusted page.  A rule yields a count, a boolean or a
member of a closed set, never upstream text, names, paths or identifiers.

Only files_search has recorded top-level result keys that are safe to derive
from (W3-38 section 3.6).  Add rules for another tool only after its result
shape has been verified.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

__all__ = ["MAX_COUNT", "READ_PROJECTIONS", "project_read_result"]

#: Counts are capped so that a projection stays small and coarse.
MAX_COUNT = 1000

#: Returns the projected value, or None to leave the field out.
Rule = Callable[[Any], Any]


def _count(value: Any) -> int | None:
    return min(len(value), MAX_COUNT) if isinstance(value, list) else None


def _flag(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _one_of(*allowed: str) -> Rule:
    def rule(value: Any) -> str | None:
        return value if isinstance(value, str) and value in allowed else None

    return rule


_STATUS_ONLY: tuple[tuple[str, str, Rule], ...] = ()

#: upstream tool name -> ((output field, upstream key, rule), ...)
READ_PROJECTIONS: Mapping[str, tuple[tuple[str, str, Rule], ...]] = MappingProxyType(
    {
        "activity_list_events": _STATUS_ONLY,
        "availability_read_absence": _STATUS_ONLY,
        "calendar_check_availability": _STATUS_ONLY,
        "calendar_list_calendars": _STATUS_ONLY,
        "calendar_list_events": _STATUS_ONLY,
        "calendar_suggest_times": _STATUS_ONLY,
        "collectives_list": _STATUS_ONLY,
        "collectives_list_members": _STATUS_ONLY,
        "collectives_pages": _STATUS_ONLY,
        "collectives_read": _STATUS_ONLY,
        "collectives_search": _STATUS_ONLY,
        "contacts_list_addressbooks": _STATUS_ONLY,
        "contacts_read_contact": _STATUS_ONLY,
        "contacts_search_contacts": _STATUS_ONLY,
        "deck_followup_cards": _STATUS_ONLY,
        "deck_list_boards": _STATUS_ONLY,
        "deck_list_card_files": _STATUS_ONLY,
        "deck_list_cards": _STATUS_ONLY,
        "deck_list_labels": _STATUS_ONLY,
        "deck_list_stacks": _STATUS_ONLY,
        "deck_read_card": _STATUS_ONLY,
        "deck_read_card_dependencies": _STATUS_ONLY,
        "files_image_search": _STATUS_ONLY,
        "files_image_view": _STATUS_ONLY,
        "files_images_view": _STATUS_ONLY,
        "files_list": _STATUS_ONLY,
        "files_list_shares": _STATUS_ONLY,
        "files_list_tags": _STATUS_ONLY,
        "files_read": _STATUS_ONLY,
        "files_read_comments": _STATUS_ONLY,
        "files_search": (
            ("result_count", "files", _count),
            ("full_text_active", "full_text_active", _flag),
            ("search_mode", "search_mode", _one_of("auto", "name")),
        ),
        "files_tree": _STATUS_ONLY,
        "files_version_read": _STATUS_ONLY,
        "files_versions_list": _STATUS_ONLY,
        "forms_list_forms": _STATUS_ONLY,
        "forms_list_submissions": _STATUS_ONLY,
        "forms_read_form": _STATUS_ONLY,
        "forms_read_submission": _STATUS_ONLY,
        "logs_analyze": _STATUS_ONLY,
        "logs_list": _STATUS_ONLY,
        "mail_list_accounts": _STATUS_ONLY,
        "mail_list_mailboxes": _STATUS_ONLY,
        "mail_list_messages": _STATUS_ONLY,
        "mail_read_attachment": _STATUS_ONLY,
        "mail_read_message": _STATUS_ONLY,
        "mail_read_thread": _STATUS_ONLY,
        "mail_search_messages": _STATUS_ONLY,
        "mcp_guide": _STATUS_ONLY,
        "mcp_status": _STATUS_ONLY,
        "notes_list": _STATUS_ONLY,
        "notes_read": _STATUS_ONLY,
        "notes_search": _STATUS_ONLY,
        "notifications_list": _STATUS_ONLY,
        "polls_list_polls": _STATUS_ONLY,
        "polls_read_poll": _STATUS_ONLY,
        "routines_prepare_meeting": _STATUS_ONLY,
        "status_read_own": _STATUS_ONLY,
        "tables_list_columns": _STATUS_ONLY,
        "tables_list_rows": _STATUS_ONLY,
        "tables_list_tables": _STATUS_ONLY,
        "tables_list_views": _STATUS_ONLY,
        "talk_list_conversations": _STATUS_ONLY,
        "talk_list_unread": _STATUS_ONLY,
        "talk_read_messages": _STATUS_ONLY,
        "talk_read_unread": _STATUS_ONLY,
        "tasks_list_calendars": _STATUS_ONLY,
        "tasks_list_tasks": _STATUS_ONLY,
        "tasks_read_task": _STATUS_ONLY,
        "users_search": _STATUS_ONLY,
    }
)


def project_read_result(
    upstream_tool_name: str, structured_content: Any
) -> dict[str, Any]:
    """Return the MCP-safe summary; KeyError for a tool without an entry."""
    rules = READ_PROJECTIONS[upstream_tool_name]
    fields: dict[str, Any] = {}
    if isinstance(structured_content, Mapping):
        for name, key, rule in rules:
            value = rule(structured_content.get(key))
            if value is not None:
                fields[name] = value
    return {
        "schema_version": 1,
        "tool": upstream_tool_name,
        "fields": fields,
        "content_location": "trusted_page_only",
    }
