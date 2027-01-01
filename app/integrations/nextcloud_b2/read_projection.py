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

import json
import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC
from email.utils import parsedate_to_datetime
from types import MappingProxyType
from typing import Any, NoReturn

__all__ = [
    "MAX_COUNT",
    "MAX_ITEMS",
    "MAX_ITEMS_BYTES",
    "MAX_TITLE_CHARS",
    "READ_PROJECTIONS",
    "project_read_result",
]

MAX_COUNT = 1000
MAX_ITEMS = 50
#: Encoded size of one item list.  The Hub stores at most 16 KiB per result.
MAX_ITEMS_BYTES = 12 * 1024
MAX_TITLE_CHARS = 80

_WITHHELD = "[withheld]"
_MASK = "[masked]"
_SECRET_WORDS = re.compile(
    r"pass(?:word|wd)|secret|token|api[-_ ]?key|private[-_ ]?key"
    r"|密码|口令|密钥|令牌",
    re.IGNORECASE,
)
_URL = re.compile(r"[a-z][a-z0-9+.-]*://\S+", re.IGNORECASE)
_EMAIL = re.compile(r"[^\s@/]+@[^\s@/]+")
_LONG_WORD = re.compile(r"[A-Za-z0-9_+=-]{24,}")
_DIGITS = re.compile(r"(?:\d[ .-]?){9,}\d|\d{6,}")
_ISO = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2}))?"
)
_TASK_STATUSES = frozenset({"NEEDS-ACTION", "IN-PROCESS", "COMPLETED", "CANCELLED"})


class _Unrecognized(Exception):
    """The result does not have the verified shape."""


Projector = Callable[[Sequence[Any]], dict[str, Any]]


# -- parsing ------------------------------------------------------------------


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate_json_key")
    return document


def _reject_constant(value: str) -> NoReturn:
    raise ValueError("non_finite_number")


def _document(block: Any) -> Any:
    if not isinstance(block, Mapping) or block.get("type") != "text":
        raise _Unrecognized
    text = block.get("text")
    if not isinstance(text, str):
        raise _Unrecognized
    try:
        return json.loads(
            text, object_pairs_hook=_unique_keys, parse_constant=_reject_constant
        )
    except (ValueError, RecursionError):
        raise _Unrecognized from None


def _only(content: Sequence[Any]) -> Any:
    if len(content) != 1:
        raise _Unrecognized
    return _document(content[0])


def _require(value: Any, kind: type) -> Any:
    if type(value) is not kind:
        raise _Unrecognized
    return value


# -- values -------------------------------------------------------------------


def _mask_long_word(match: re.Match[str]) -> str:
    word = match.group(0)
    return _MASK if any(char.isdigit() for char in word) else word


def _title(value: str) -> dict[str, Any]:
    text = unicodedata.normalize("NFKC", value)
    # Drops control, format (including bidi overrides) and surrogate characters.
    text = "".join(c for c in text if not unicodedata.category(c).startswith("C"))
    if _SECRET_WORDS.search(text):
        return {"title": _WITHHELD, "masked": True}
    masked = _URL.sub(_MASK, text)
    masked = _EMAIL.sub(_MASK, masked)
    masked = _LONG_WORD.sub(_mask_long_word, masked)
    masked = _DIGITS.sub(_MASK, masked)
    item: dict[str, Any] = {"title": masked[:MAX_TITLE_CHARS]}
    if masked != text:
        item["masked"] = True
    if len(masked) > MAX_TITLE_CHARS:
        item["cut"] = True
    return item


def _when(value: Any) -> str | None:
    return value if isinstance(value, str) and _ISO.fullmatch(value) else None


def _modified(value: Any) -> str | None:
    """Reformat the upstream HTTP date; anything else is dropped."""
    if not isinstance(value, str) or not value.endswith(" GMT"):
        return None
    try:
        parsed = parsedate_to_datetime(value)
        return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError):
        return None


def _number(value: Any, maximum: int) -> int | None:
    return value if type(value) is int and 0 <= value <= maximum else None


def _flag(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _present(**values: Any) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not None}


def _items(
    rows: Any, build: Callable[[Mapping[str, Any]], dict[str, Any]]
) -> dict[str, Any]:
    _require(rows, list)
    # Every row is checked, including those that do not fit.
    built = [build(_require(row, dict)) for row in rows]
    kept: list[dict[str, Any]] = []
    for item in built[:MAX_ITEMS]:
        encoded = json.dumps([*kept, item], ensure_ascii=False)
        if len(encoded.encode("utf-8")) > MAX_ITEMS_BYTES:
            break
        kept.append(item)
    return {
        "items": kept,
        "total": min(len(built), MAX_COUNT),
        "truncated": len(kept) < len(built),
    }


# -- files --------------------------------------------------------------------


def _file_type(mime: Any) -> str | None:
    if not isinstance(mime, str):
        return None
    if mime == "httpd/unix-directory":
        return "folder"
    if mime == "application/pdf":
        return "pdf"
    if mime.startswith(
        (
            "application/vnd.openxmlformats-officedocument.",
            "application/vnd.oasis.opendocument.",
            "application/vnd.ms-",
            "application/msword",
        )
    ):
        return "office"
    major = mime.split("/", 1)[0]
    return major if major in {"audio", "image", "text", "video"} else "other"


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
        "activity_list_events": None,
        "availability_read_absence": None,
        "calendar_check_availability": _availability,
        "calendar_list_calendars": _calendar_list,
        "calendar_list_events": _calendar_events,
        "calendar_suggest_times": _suggestions,
        "collectives_list": None,
        "collectives_list_members": None,
        "collectives_pages": None,
        "collectives_read": None,
        "collectives_search": None,
        "contacts_list_addressbooks": None,
        "contacts_read_contact": None,
        "contacts_search_contacts": None,
        "deck_followup_cards": None,
        "deck_list_boards": None,
        "deck_list_card_files": None,
        "deck_list_cards": None,
        "deck_list_labels": None,
        "deck_list_stacks": None,
        "deck_read_card": None,
        "deck_read_card_dependencies": None,
        "files_image_search": None,
        "files_image_view": None,
        "files_images_view": None,
        "files_list": _files_list,
        "files_list_shares": None,
        "files_list_tags": None,
        "files_read": None,
        "files_read_comments": None,
        "files_search": _files_search,
        "files_tree": _files_tree,
        "files_version_read": None,
        "files_versions_list": None,
        "forms_list_forms": None,
        "forms_list_submissions": None,
        "forms_read_form": None,
        "forms_read_submission": None,
        "logs_analyze": None,
        "logs_list": None,
        "mail_list_accounts": None,
        "mail_list_mailboxes": None,
        "mail_list_messages": None,
        "mail_read_attachment": None,
        "mail_read_message": None,
        "mail_read_thread": None,
        "mail_search_messages": None,
        "mcp_guide": None,
        "mcp_status": None,
        "notes_list": None,
        "notes_read": None,
        "notes_search": None,
        "notifications_list": None,
        "polls_list_polls": None,
        "polls_read_poll": None,
        "routines_prepare_meeting": None,
        "status_read_own": None,
        "tables_list_columns": None,
        "tables_list_rows": None,
        "tables_list_tables": None,
        "tables_list_views": None,
        "talk_list_conversations": None,
        "talk_list_unread": None,
        "talk_read_messages": None,
        "talk_read_unread": None,
        "tasks_list_calendars": _calendar_list,
        "tasks_list_tasks": _tasks_list,
        "tasks_read_task": _task_read,
        "users_search": None,
    }
)


def project_read_result(
    upstream_tool_name: str, content: Sequence[Any]
) -> dict[str, Any]:
    """Return the MCP-safe summary; KeyError for a tool without an entry.

    An unverified tool or an unexpected shape yields empty fields.
    """
    projector = READ_PROJECTIONS[upstream_tool_name]
    fields: dict[str, Any] = {}
    if projector is not None:
        try:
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
