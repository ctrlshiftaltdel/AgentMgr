"""Projections for the other read tools: counts, states, types and page markers.

Bodies, messages, comments, addresses, account names and opaque cursors are
never copied.  Tools about people or mail return no name and no subject.
Shapes follow mcp-for-nextcloud v1.4.0.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from app.integrations.nextcloud_b2.read_projection_values import (
    MAX_COUNT,
    Projector,
    _code,
    _count,
    _document,
    _epoch,
    _file_type,
    _flag,
    _has_more_by_cursor,
    _items,
    _number,
    _only,
    _present,
    _require,
    _rows,
    _tally,
    _title,
    _Unrecognized,
    _when,
)

_APP_ID = re.compile(r"[a-z0-9_]{1,64}")
_TYPE_ID = re.compile(r"[A-Za-z_]{1,32}")
_QUESTION_TYPES = frozenset(
    {
        "short",
        "long",
        "color",
        "date",
        "time",
        "linearscale",
        "multiple",
        "multiple_unique",
        "dropdown",
        "file",
        "grid",
        "ranking",
    }
)
_LOG_LEVELS = frozenset({"fatal", "error", "warning", "info", "debug"})
_STATUSES = frozenset({"online", "away", "dnd", "busy", "invisible", "offline"})
_ABSENCE_STATES = frozenset({"in_effect", "upcoming", "ended"})
_MAILBOX_ROLES = frozenset(
    {"inbox", "sent", "drafts", "trash", "junk", "archive", "all", "flagged"}
)
_SHARE_KINDS = frozenset({"user", "group", "link", "room"})
_SHARE_LEVELS = frozenset({"view", "edit", "custom"})
_COLUMN_TYPES = frozenset(
    {"text", "number", "datetime", "selection", "usergroup", "relation"}
)
_MAX_MARKER = 2**53


def _object(content: Sequence[Any]) -> Mapping[str, Any]:
    return _require(_only(content), dict)


def _boolean(document: Mapping[str, Any], key: str) -> bool:
    return _require(document.get(key), bool)


def _named(row: Mapping[str, Any], key: str) -> dict[str, Any]:
    return _title(_require(row.get(key), str))


def _matching(value: Any, pattern: re.Pattern[str]) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _marker(value: Any) -> int | None:
    return _number(value, _MAX_MARKER)


# -- activity, notifications, status, absence ---------------------------------


def _event_row(row: Mapping[str, Any]) -> dict[str, Any]:
    app = _matching(row.get("app"), _APP_ID)
    when = _when(row.get("datetime"))
    if app is None or when is None:
        raise _Unrecognized
    return {"app": app, "datetime": when}


def _activity(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("items"), _event_row),
        "has_more": _boolean(document, "truncated"),
        "partial": _boolean(document, "partial"),
        **_present(next_since=_marker(document.get("next_since"))),
    }


def _notifications(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("items"), _event_row),
        "source_truncated": _boolean(document, "truncated"),
        "partial": _boolean(document, "partial"),
    }


def _status(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        "configured": _boolean(document, "configured"),
        **_present(
            status=_code(document.get("status"), _STATUSES),
            user_defined=_flag(document.get("user_defined")),
            expired=_flag(document.get("expired")),
        ),
    }


def _absence(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    configured = _boolean(document, "configured")
    if not configured:
        return {"configured": False}
    absence = _require(document.get("absence"), dict)
    return {
        "configured": True,
        **_present(
            state=_code(absence.get("state"), _ABSENCE_STATES),
            first_day=_when(absence.get("first_day")),
            last_day=_when(absence.get("last_day")),
        ),
    }


# -- collectives --------------------------------------------------------------


def _collective(row: Mapping[str, Any]) -> dict[str, Any]:
    return {**_named(row, "name"), **_present(can_edit=_flag(row.get("can_edit")))}


def _collectives(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("collectives"), _collective),
        "has_more": _has_more_by_cursor(document, "next_cursor"),
    }


def _members(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    levels = [row.get("level") for row in _rows(document.get("members"))]
    return {
        "member_count": _count(levels),
        "level_counts": _tally(
            levels, frozenset({"owner", "admin", "moderator", "member", "none"})
        ),
        "you_can_manage": _boolean(document, "you_can_manage"),
        "has_more": _has_more_by_cursor(document, "next_cursor"),
    }


def _page_row(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_named(row, "title"),
        **_present(
            size=_marker(row.get("size")), modified=_epoch(row.get("timestamp"))
        ),
    }


def _pages(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("pages"), _page_row),
        "has_more": _has_more_by_cursor(document, "next_cursor"),
    }


# -- contacts and people ------------------------------------------------------


def _book(row: Mapping[str, Any]) -> dict[str, Any]:
    return {**_named(row, "name"), "writable": _boolean(row, "writable")}


def _address_books(content: Sequence[Any]) -> dict[str, Any]:
    return _items(_only(content), _book)


def _offset_page(document: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "has_more": _boolean(document, "hasMore"),
        **_present(next_offset=_marker(document.get("nextOffset"))),
    }


def _contacts(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        "count": _count(_rows(document.get("contacts"))),
        **_offset_page(document),
    }


def _people(content: Sequence[Any]) -> dict[str, Any]:
    kinds = [row.get("type") for row in _rows(_only(content))]
    return {
        "count": _count(kinds),
        "type_counts": _tally(kinds, frozenset({"user", "group"})),
    }


# -- deck ---------------------------------------------------------------------


def _board(row: Mapping[str, Any]) -> dict[str, Any]:
    return {**_named(row, "title"), "archived": _boolean(row, "archived")}


def _boards(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("boards"), _board),
        "source_truncated": _boolean(document, "truncated"),
    }


def _stack(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_named(row, "title"),
        **_present(cards_count=_number(row.get("cardsCount"), MAX_COUNT)),
    }


def _stacks(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("stacks"), _stack),
        "source_truncated": _boolean(document, "truncated"),
    }


def _card(row: Mapping[str, Any]) -> dict[str, Any]:
    labels = row.get("labels")
    return {
        **_named(row, "title"),
        "archived": _boolean(row, "archived"),
        "done": row.get("done") is not None,
        "overdue": _boolean(row, "overdue"),
        "assignee_count": _count(_rows(row.get("assignedUsers"))),
        **_present(
            label_count=None if labels is None else _count(_rows(labels)),
            due=_when(row.get("dueAt")) or _when(row.get("duedate")),
        ),
    }


def _offset_window(document: Mapping[str, Any]) -> dict[str, Any]:
    # `total` is null upstream while more entries may follow.
    return _present(
        limit=_marker(document.get("limit")),
        offset=_marker(document.get("offset")),
        source_total=_marker(document.get("total")),
    )


def _cards(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {**_items(document.get("cards"), _card), **_offset_window(document)}


def _one_card(content: Sequence[Any]) -> dict[str, Any]:
    return _items([_only(content)], _card)


def _label(row: Mapping[str, Any]) -> dict[str, Any]:
    return _named(row, "title")


def _labels(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {**_items(document.get("labels"), _label), **_offset_window(document)}


def _followups(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    groups = _rows(document.get("groups"))
    cards: dict[int, Mapping[str, Any]] = {}
    for group in groups:
        # A card with several assignees is listed once per assignee.
        for card in _rows(group.get("cards")):
            cards[_require(card.get("id"), int)] = card
    return {
        **_items(list(cards.values()), _card),
        "assignee_group_count": _count(groups),
        "source_truncated": _boolean(document, "truncated"),
    }


def _card_files(content: Sequence[Any]) -> dict[str, Any]:
    return {"count": _count(_rows(_object(content).get("items")))}


def _dependencies(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        "node_count": _count(_rows(document.get("nodes"))),
        "edge_count": _count(_rows(document.get("edges"))),
        "complete": _boolean(document, "complete"),
    }


# -- files: shares, tags, comments, versions ----------------------------------


def _share(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "has_password": _boolean(row, "hasPassword"),
        **_present(
            type=_code(row.get("type"), _SHARE_KINDS),
            permission=_code(row.get("permission"), _SHARE_LEVELS),
            reshare=_flag(row.get("reshare")),
            expires=_when(row.get("expires")),
        ),
    }


def _shares(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("shares"), _share),
        **_present(
            has_more=_flag(document.get("hasMore")),
            next_offset=_marker(document.get("nextOffset")),
        ),
    }


def _tag(row: Mapping[str, Any]) -> dict[str, Any]:
    return {**_named(row, "name"), **_present(can_assign=_flag(row.get("can_assign")))}


def _tags(content: Sequence[Any]) -> dict[str, Any]:
    return _items(_object(content).get("tags"), _tag)


def _comments(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    rows = _rows(document.get("comments"))
    next_offset = _marker(document.get("next_offset"))
    return {
        "count": _count(rows),
        "unread_count": _count([r for r in rows if r.get("unread") is True]),
        "has_more": next_offset is not None,
        **_present(next_offset=next_offset),
    }


def _version(row: Mapping[str, Any]) -> dict[str, Any]:
    when = _when(row.get("timestamp"))
    if when is None:
        raise _Unrecognized
    return {
        "modified": when,
        **_present(
            size=_marker(row.get("size")), type=_file_type(row.get("mime"))
        ),
    }


def _versions(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("versions"), _version),
        "source_truncated": _boolean(document, "truncated"),
    }


# -- forms --------------------------------------------------------------------


def _untrusted(document: Mapping[str, Any]) -> Mapping[str, Any]:
    return _require(document.get("untrusted"), dict)


def _form(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_named(row, "title"),
        # The numeric state code is passed on without interpretation.
        **_present(
            state_code=_number(row.get("state"), 99),
            expires=_epoch(row.get("expires")),
        ),
    }


def _forms(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(_untrusted(document).get("forms"), _form),
        "has_more": _boolean(document, "hasMore"),
    }


def _form_read(content: Sequence[Any]) -> dict[str, Any]:
    form = _require(_untrusted(_object(content)).get("form"), dict)
    questions = _rows(form.get("questions"))
    kinds = [q.get("type") for q in questions]
    return {
        **_items([form], _form),
        "question_count": _count(kinds),
        "question_type_counts": _tally(kinds, _QUESTION_TYPES),
        "required_count": _count(
            [q for q in questions if q.get("isRequired") is True]
        ),
    }


def _submissions(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        "count": _count(_rows(_untrusted(document).get("submissions"))),
        "has_more": _boolean(document, "hasMore"),
    }


# -- server logs (structured content) -----------------------------------------


def _scan(document: Mapping[str, Any]) -> dict[str, Any]:
    scan = _require(document.get("scan"), dict)
    return {
        "source_truncated": _boolean(scan, "truncated"),
        **_present(
            scanned=_marker(scan.get("scanned")),
            next_offset=_marker(scan.get("nextOffset")),
        ),
    }


def _logs_list(content: Sequence[Any]) -> dict[str, Any]:
    # For the log tools the caller passes the structured content as one item.
    document = _require(content[0], dict)
    levels = [row.get("level") for row in _rows(document.get("entries"))]
    return {
        "count": _count(levels),
        "level_counts": _tally(levels, _LOG_LEVELS),
        **_scan(document),
    }


def _logs_analyze(content: Sequence[Any]) -> dict[str, Any]:
    document = _require(content[0], dict)
    summary = _require(document.get("summary"), dict)
    by_level = summary.get("byLevel")
    # PHP writes an empty map as an empty array.
    if by_level == []:
        by_level = {}
    counts = _require(by_level, dict)
    return {
        **_present(
            matched=_marker(summary.get("matched")),
            distinct_signatures=_marker(summary.get("distinctSignatures")),
        ),
        "level_counts": {
            level: min(counts[level], MAX_COUNT)
            for level in sorted(_LOG_LEVELS)
            if _marker(counts.get(level)) is not None
        },
        **_scan(document),
    }


# -- mail ---------------------------------------------------------------------


def _accounts(content: Sequence[Any]) -> dict[str, Any]:
    return {"count": _count(_rows(_object(content).get("accounts")))}


def _mailbox(row: Mapping[str, Any]) -> dict[str, Any]:
    # Folder names are left out; only the standard role is named.
    return _present(
        role=_code(row.get("special"), _MAILBOX_ROLES),
        unread=_marker(row.get("unread")),
        messages=_marker(row.get("total")),
        selectable=_flag(row.get("selectable")),
    )


def _mailboxes(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("mailboxes"), _mailbox),
        **_present(mailbox_count=_marker(document.get("mailboxCount"))),
        **_offset_page(document),
    }


def _messages(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    rows = _rows(document.get("messages"))
    return {
        "count": _count(rows),
        "unread_count": _count([r for r in rows if r.get("unread") is True]),
        "flagged_count": _count([r for r in rows if r.get("flagged") is True]),
        "with_attachments_count": _count(
            [r for r in rows if r.get("hasAttachments") is True]
        ),
        "has_more": _boolean(document, "hasMore"),
    }


def _thread(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        "count": _count(_rows(document.get("messages"))),
        "source_truncated": _boolean(document, "truncated"),
        **_present(thread_size=_marker(document.get("threadSize"))),
    }


# -- notes --------------------------------------------------------------------


def _note(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_named(row, "title"),
        **_present(modified=_epoch(row.get("modified"))),
    }


def _notes(content: Sequence[Any]) -> dict[str, Any]:
    # A second block says that no notes folder exists.
    if len(content) not in (1, 2):
        raise _Unrecognized
    fields = _items(_document(content[0]), _note)
    if len(content) == 2:
        notice = _require(_document(content[1]), dict)
        if notice.get("notesFolderFound") is not False:
            raise _Unrecognized
        fields["notes_folder_found"] = False
    return fields


# -- polls --------------------------------------------------------------------


def _poll(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_named(row, "title"),
        **_present(
            type=_matching(row.get("type"), _TYPE_ID),
            archived=_flag(row.get("isArchived")),
            expired=_flag(row.get("isExpired")),
        ),
    }


def _polls(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items(document.get("polls"), _poll),
        "has_more": _boolean(document, "hasMore"),
    }


def _poll_read(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_items([document.get("poll")], _poll),
        "option_count": _count(_rows(document.get("options"))),
        "has_more": _boolean(document, "hasMore"),
    }


# -- tables -------------------------------------------------------------------


def _table(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_named(row, "title"),
        "archived": _boolean(row, "archived"),
        **_present(owned_by_me=_flag(row.get("ownedByMe"))),
    }


def _table_view(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_named(row, "title"),
        **_present(column_count=_number(row.get("columnCount"), MAX_COUNT)),
    }


def _column(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **_named(row, "title"),
        "mandatory": _boolean(row, "mandatory"),
        **_present(type=_code(row.get("type"), _COLUMN_TYPES)),
    }


def _tables(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {**_items(document.get("tables"), _table), **_offset_page(document)}


def _table_views(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {**_items(document.get("views"), _table_view), **_offset_page(document)}


def _columns(content: Sequence[Any]) -> dict[str, Any]:
    return _items(_object(content).get("columns"), _column)


def _table_rows(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        "count": _count(_require(document.get("rows"), list)),
        "has_more": _boolean(document, "hasMore"),
        **_present(truncated_cells=_marker(document.get("truncatedCells"))),
    }


# -- talk ---------------------------------------------------------------------


def _conversation_totals(rows: list[Mapping[str, Any]]) -> dict[str, Any]:
    unread = [_require(r.get("unreadMessages"), int) for r in rows]
    types: dict[str, int] = {}
    for row in rows:
        # Numeric Talk type codes, passed on without interpretation.
        code = str(_require(_number(row.get("type"), 99), int))
        types[code] = min(types.get(code, 0) + 1, MAX_COUNT)
    return {
        "count": _count(rows),
        "with_unread_count": _count([n for n in unread if n > 0]),
        "unread_message_count": min(sum(max(n, 0) for n in unread), MAX_COUNT),
        "archived_count": _count([r for r in rows if r.get("archived") is True]),
        "type_code_counts": types,
    }


def _conversations(content: Sequence[Any]) -> dict[str, Any]:
    return _conversation_totals(_rows(_object(content).get("conversations")))


def _unread_conversations(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        **_conversation_totals(_rows(document.get("conversations"))),
        "has_more": _has_more_by_cursor(document, "nextCursor"),
    }


def _chat(content: Sequence[Any]) -> dict[str, Any]:
    return {"count": _count(_rows(_object(content).get("messages")))}


def _unread_chat(content: Sequence[Any]) -> dict[str, Any]:
    document = _object(content)
    return {
        "count": _count(_rows(document.get("messages"))),
        "has_more": _has_more_by_cursor(document, "nextCursor"),
    }


#: Tools whose projector reads `structuredContent` instead of text blocks.
STRUCTURED_TOOLS = frozenset({"logs_analyze", "logs_list"})

APP_PROJECTIONS: Mapping[str, Projector] = {
    "activity_list_events": _activity,
    "availability_read_absence": _absence,
    "collectives_list": _collectives,
    "collectives_list_members": _members,
    "collectives_pages": _pages,
    "collectives_search": _pages,
    "contacts_list_addressbooks": _address_books,
    "contacts_search_contacts": _contacts,
    "deck_followup_cards": _followups,
    "deck_list_boards": _boards,
    "deck_list_card_files": _card_files,
    "deck_list_cards": _cards,
    "deck_list_labels": _labels,
    "deck_list_stacks": _stacks,
    "deck_read_card": _one_card,
    "deck_read_card_dependencies": _dependencies,
    "files_list_shares": _shares,
    "files_list_tags": _tags,
    "files_read_comments": _comments,
    "files_versions_list": _versions,
    "forms_list_forms": _forms,
    "forms_list_submissions": _submissions,
    "forms_read_form": _form_read,
    "logs_analyze": _logs_analyze,
    "logs_list": _logs_list,
    "mail_list_accounts": _accounts,
    "mail_list_mailboxes": _mailboxes,
    "mail_list_messages": _messages,
    "mail_read_thread": _thread,
    "mail_search_messages": _messages,
    "notes_list": _notes,
    "notes_search": _notes,
    "notifications_list": _notifications,
    "polls_list_polls": _polls,
    "polls_read_poll": _poll_read,
    "status_read_own": _status,
    "tables_list_columns": _columns,
    "tables_list_rows": _table_rows,
    "tables_list_tables": _tables,
    "tables_list_views": _table_views,
    "talk_list_conversations": _conversations,
    "talk_list_unread": _unread_conversations,
    "talk_read_messages": _chat,
    "talk_read_unread": _unread_chat,
    "users_search": _people,
}
