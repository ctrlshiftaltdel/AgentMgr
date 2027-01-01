"""Per-tool MCP projection of Nextcloud read results (#229).

Default deny.  Every read tool has an entry; None means nothing is returned.
A projector exists only where the result shape was checked against the public
source of mcp-for-nextcloud v1.4.0.  Those tools answer with JSON documents in
text content blocks.  Text of any other tool is never parsed.

Only the fields built here leave the trusted page.  Bodies, excerpts,
descriptions, attachments, locations, reminders, paths, identifiers and account
names are never copied.  Names and titles are user-controlled: they are
cleaned, masked and cut, and marked as untrusted data.  Masking is a heuristic
and cannot recognize every sensitive value.  See
docs/operations/nextcloud-read-projection.md.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Any

from app.integrations.nextcloud_b2.read_projection_apps import (
    APP_PROJECTIONS,
    STRUCTURED_TOOLS,
)
from app.integrations.nextcloud_b2.read_projection_values import (
    MAX_COUNT,
    MAX_ITEMS,
    MAX_ITEMS_BYTES,
    MAX_TITLE_CHARS,
    Projector,
    _document,
    _file_type,
    _flag,
    _items,
    _modified,
    _number,
    _only,
    _present,
    _require,
    _title,
    _Unrecognized,
    _when,
)

__all__ = [
    "MAX_COUNT",
    "MAX_ITEMS",
    "MAX_ITEMS_BYTES",
    "MAX_TITLE_CHARS",
    "READ_PROJECTIONS",
    "project_read_result",
]

_TASK_STATUSES = frozenset({"NEEDS-ACTION", "IN-PROCESS", "COMPLETED", "CANCELLED"})


# -- files --------------------------------------------------------------------


def _file(row: Mapping[str, Any], *, mime_key: str) -> dict[str, Any]:
    is_dir = _require(row.get("isDir"), bool)
    return {
        **_title(_require(row.get("name"), str)),
        "is_dir": is_dir,
        **_present(
            type=_file_type(row.get(mime_key)),
            size=None if is_dir else _number(row.get("size"), 2**53),
            modified=_modified(row.get("mtime")),
        ),
    }


def _files_list(content: Sequence[Any]) -> dict[str, Any]:
    return _items(_only(content), lambda row: _file(row, mime_key="contentType"))


def _files_tree(content: Sequence[Any]) -> dict[str, Any]:
    document = _require(_only(content), dict)
    positions: dict[str, int] = {}

    def build(row: Mapping[str, Any]) -> dict[str, Any]:
        path = _require(row.get("path"), str)
        item = _file(row, mime_key="mime")
        # The hierarchy is kept as positions in this list; paths stay behind.
        parent = positions.get(path.rpartition("/")[0])
        if parent is not None:
            item["parent_index"] = parent
        positions[path] = len(positions)
        return item

    fields = _items(document.get("entries"), build)
    fields["source_truncated"] = _require(document.get("truncated"), bool)
    return fields


def _files_search(content: Sequence[Any]) -> dict[str, Any]:
    document = _require(_only(content), dict)
    mode = document.get("search_mode")
    if mode not in ("name_only", "content"):
        raise _Unrecognized
    fields = _items(
        document.get("files"), lambda row: _file(row, mime_key="contentType")
    )
    fields["search_mode"] = mode
    fields["full_text_active"] = _require(document.get("full_text_active"), bool)
    return fields


# -- calendar -----------------------------------------------------------------


def _calendar(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_title(_require(row.get("name"), str)),
        "writable": _require(row.get("writable"), bool),
    }


def _calendar_list(content: Sequence[Any]) -> dict[str, Any]:
    return _items(_only(content), _calendar)


def _event(row: Mapping[str, Any]) -> dict[str, Any]:
    start = _when(row.get("start"))
    if start is None:
        raise _Unrecognized
    return {
        **_title(_require(row.get("summary"), str)),
        "start": start,
        **_present(end=_when(row.get("end")), all_day=_flag(row.get("allDay"))),
    }


def _calendar_events(content: Sequence[Any]) -> dict[str, Any]:
    # A second block is sent only when upstream cut the list.
    if len(content) not in (1, 2):
        raise _Unrecognized
    fields = _items(_document(content[0]), _event)
    cut = False
    if len(content) == 2:
        if _require(_document(content[1]), dict).get("truncated") is not True:
            raise _Unrecognized
        cut = True
    fields["source_truncated"] = cut
    return fields


def _availability(content: Sequence[Any]) -> dict[str, Any]:
    document = _require(_only(content), dict)
    counts = {"free": 0, "busy": 0, "unknown": 0}
    for row in _require(document.get("participants"), list):
        status = _require(row, dict).get("status")
        if status not in ("free", "busy", "unknown"):
            raise _Unrecognized
        counts[status] = min(counts[status] + 1, MAX_COUNT)
    start, end = _when(document.get("start")), _when(document.get("end"))
    if start is None or end is None:
        raise _Unrecognized
    return {
        "start": start,
        "end": end,
        "participant_counts": counts,
        "complete": _require(document.get("complete"), bool),
    }


def _window(row: Mapping[str, Any]) -> dict[str, Any]:
    start, end = _when(row.get("start")), _when(row.get("end"))
    if start is None or end is None:
        raise _Unrecognized
    return {"start": start, "end": end}


def _suggestions(content: Sequence[Any]) -> dict[str, Any]:
    document = _require(_only(content), dict)
    return {
        **_items(document.get("suggestions"), _window),
        "partial": _require(document.get("partial"), bool),
        "source_truncated": _require(document.get("truncated"), bool),
        **_present(
            actor_included=_flag(document.get("actor_included")),
            next_index=_number(document.get("next_index"), 1_000_000),
        ),
    }


# -- tasks --------------------------------------------------------------------


def _task(row: Mapping[str, Any]) -> dict[str, Any]:
    status = row.get("status")
    if not isinstance(status, str) or status not in _TASK_STATUSES:
        status = None
    return {
        **_title(_require(row.get("summary"), str)),
        **_present(
            status=status,
            percent_complete=_number(row.get("percentComplete"), 100),
            priority=_number(row.get("priority"), 9),
            start=_when(row.get("start")),
            due=_when(row.get("due")),
            completed=_when(row.get("completed")),
            recurring=_flag(row.get("recurring")),
        ),
    }


def _tasks_list(content: Sequence[Any]) -> dict[str, Any]:
    document = _require(_only(content), dict)
    return {
        **_items(document.get("tasks"), _task),
        "has_more": _require(document.get("hasMore"), bool),
        **_present(next_offset=_number(document.get("nextOffset"), 1_000_000)),
    }


def _task_read(content: Sequence[Any]) -> dict[str, Any]:
    return _items([_only(content)], _task)


#: upstream tool name -> projector, or None for "nothing is returned".
READ_PROJECTIONS: Mapping[str, Projector | None] = MappingProxyType(
    {
        "activity_list_events": APP_PROJECTIONS["activity_list_events"],
        "availability_read_absence": APP_PROJECTIONS["availability_read_absence"],
        "calendar_check_availability": _availability,
        "calendar_list_calendars": _calendar_list,
        "calendar_list_events": _calendar_events,
        "calendar_suggest_times": _suggestions,
        "collectives_list": APP_PROJECTIONS["collectives_list"],
        "collectives_list_members": APP_PROJECTIONS["collectives_list_members"],
        "collectives_pages": APP_PROJECTIONS["collectives_pages"],
        "collectives_read": None,
        "collectives_search": APP_PROJECTIONS["collectives_search"],
        "contacts_list_addressbooks": APP_PROJECTIONS["contacts_list_addressbooks"],
        "contacts_read_contact": None,
        "contacts_search_contacts": APP_PROJECTIONS["contacts_search_contacts"],
        "deck_followup_cards": APP_PROJECTIONS["deck_followup_cards"],
        "deck_list_boards": APP_PROJECTIONS["deck_list_boards"],
        "deck_list_card_files": APP_PROJECTIONS["deck_list_card_files"],
        "deck_list_cards": APP_PROJECTIONS["deck_list_cards"],
        "deck_list_labels": APP_PROJECTIONS["deck_list_labels"],
        "deck_list_stacks": APP_PROJECTIONS["deck_list_stacks"],
        "deck_read_card": APP_PROJECTIONS["deck_read_card"],
        "deck_read_card_dependencies": APP_PROJECTIONS["deck_read_card_dependencies"],
        "files_image_search": None,
        "files_image_view": None,
        "files_images_view": None,
        "files_list": _files_list,
        "files_list_shares": APP_PROJECTIONS["files_list_shares"],
        "files_list_tags": APP_PROJECTIONS["files_list_tags"],
        "files_read": None,
        "files_read_comments": APP_PROJECTIONS["files_read_comments"],
        "files_search": _files_search,
        "files_tree": _files_tree,
        "files_version_read": None,
        "files_versions_list": APP_PROJECTIONS["files_versions_list"],
        "forms_list_forms": APP_PROJECTIONS["forms_list_forms"],
        "forms_list_submissions": APP_PROJECTIONS["forms_list_submissions"],
        "forms_read_form": APP_PROJECTIONS["forms_read_form"],
        "forms_read_submission": None,
        "logs_analyze": APP_PROJECTIONS["logs_analyze"],
        "logs_list": APP_PROJECTIONS["logs_list"],
        "mail_list_accounts": APP_PROJECTIONS["mail_list_accounts"],
        "mail_list_mailboxes": APP_PROJECTIONS["mail_list_mailboxes"],
        "mail_list_messages": APP_PROJECTIONS["mail_list_messages"],
        "mail_read_attachment": None,
        "mail_read_message": None,
        "mail_read_thread": APP_PROJECTIONS["mail_read_thread"],
        "mail_search_messages": APP_PROJECTIONS["mail_search_messages"],
        "mcp_guide": None,
        "mcp_status": None,
        "notes_list": APP_PROJECTIONS["notes_list"],
        "notes_read": None,
        "notes_search": APP_PROJECTIONS["notes_search"],
        "notifications_list": APP_PROJECTIONS["notifications_list"],
        "polls_list_polls": APP_PROJECTIONS["polls_list_polls"],
        # Votes, voter names and participation links stay on the trusted page.
        "polls_list_links": None,
        "polls_list_votes": None,
        "polls_read_poll": APP_PROJECTIONS["polls_read_poll"],
        "polls_read_results": None,
        "routines_prepare_meeting": None,
        "status_read_own": APP_PROJECTIONS["status_read_own"],
        "tables_list_columns": APP_PROJECTIONS["tables_list_columns"],
        "tables_list_rows": APP_PROJECTIONS["tables_list_rows"],
        "tables_list_tables": APP_PROJECTIONS["tables_list_tables"],
        "tables_list_views": APP_PROJECTIONS["tables_list_views"],
        "talk_list_conversations": APP_PROJECTIONS["talk_list_conversations"],
        "talk_list_unread": APP_PROJECTIONS["talk_list_unread"],
        "talk_read_messages": APP_PROJECTIONS["talk_read_messages"],
        "talk_read_unread": APP_PROJECTIONS["talk_read_unread"],
        "tasks_list_calendars": _calendar_list,
        "tasks_list_tasks": _tasks_list,
        "tasks_read_task": _task_read,
        "users_search": APP_PROJECTIONS["users_search"],
    }
)


def project_read_result(
    upstream_tool_name: str,
    content: Sequence[Any],
    structured_content: Any = None,
) -> dict[str, Any]:
    """Return the MCP-safe summary; KeyError for a tool without an entry.

    An unverified tool or an unexpected shape yields empty fields.
    """
    projector = READ_PROJECTIONS[upstream_tool_name]
    fields: dict[str, Any] = {}
    if projector is not None:
        try:
            if upstream_tool_name in STRUCTURED_TOOLS:
                fields = projector((structured_content,))
            else:
                fields = projector(content)
        except _Unrecognized:
            fields = {}
    if any("title" in item for item in fields.get("items", ())):
        fields["titles_are_untrusted_data"] = True
    return {
        "schema_version": 1,
        "tool": upstream_tool_name,
        "fields": fields,
        "content_location": "trusted_page_only",
    }
