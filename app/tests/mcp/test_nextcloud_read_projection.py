"""Per-tool projection, one-off view and A-Web read routes (#229).

Pure tests with synthetic data only: no database and no network.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from app.governance.nextcloud_tool_map import TOOL_MAPPINGS
from app.integrations.nextcloud import ToolCallOutcome
from app.integrations.nextcloud_b2 import aweb
from app.integrations.nextcloud_b2.factory import (
    ENABLE_NEXTCLOUD_AWEB_READ_ENV,
    is_aweb_read_enabled,
)
from app.integrations.nextcloud_b2.read_projection import (
    MAX_ITEMS,
    READ_PROJECTIONS,
    project_read_result,
)
from app.integrations.nextcloud_b2.read_view import (
    MAX_VIEW_TEXT_CHARS,
    build_read_view,
)

SECRET = "synthetic-sensitive-value"


def _text(*texts: str) -> tuple[dict[str, str], ...]:
    return tuple({"type": "text", "text": text} for text in texts)


def _blocks(*documents: Any) -> tuple[dict[str, str], ...]:
    return _text(*(json.dumps(d, ensure_ascii=False) for d in documents))


def test_projection_covers_exactly_the_read_tools() -> None:
    reads = {m.upstream_tool_name for m in TOOL_MAPPINGS if m.gate_class == "read"}
    assert set(READ_PROJECTIONS) == reads
    assert len(reads) == 72


@pytest.mark.parametrize("tool", sorted(READ_PROJECTIONS))
def test_unlisted_output_never_leaves(tool: str) -> None:
    document = {
        SECRET: SECRET,
        "content": SECRET,
        "files": [{"name": "n", "isDir": False, "path": SECRET, "excerpts": [SECRET]}],
        "entries": [{"name": "n", "isDir": False, "path": SECRET}],
        "search_mode": SECRET,
        "full_text_active": SECRET,
    }
    for content in (_blocks(document), _blocks([document]), _text(SECRET)):
        assert SECRET not in json.dumps(project_read_result(tool, content))


PAGE_ONLY = {
    "collectives_read",
    "contacts_read_contact",
    "files_image_search",
    "files_image_view",
    "files_images_view",
    "files_read",
    "files_version_read",
    "forms_read_submission",
    "mail_read_attachment",
    "mail_read_message",
    "mcp_guide",
    "mcp_status",
    "notes_read",
    "polls_list_links",
    "polls_list_votes",
    "polls_read_results",
    "routines_prepare_meeting",
}
UNVERIFIED = sorted(t for t, projector in READ_PROJECTIONS.items() if not projector)


def test_only_verified_tools_have_a_projector() -> None:
    assert len(UNVERIFIED) == 17
    assert set(UNVERIFIED) == PAGE_ONLY
    rows = [{"name": "n", "summary": "s", "isDir": False}]
    for tool in UNVERIFIED:
        assert project_read_result(tool, _blocks(rows))["fields"] == {}


def _file_row(**extra: Any) -> dict[str, Any]:
    return {
        "name": "report.pdf",
        "path": f"{SECRET}/report.pdf",
        "isDir": False,
        "size": 12,
        "mtime": "Fri, 01 Jan 2027 08:00:00 GMT",
        "contentType": "application/pdf",
        "access": SECRET,
        **extra,
    }


FILE_ITEM = {
    "title": "report.pdf",
    "is_dir": False,
    "type": "pdf",
    "size": 12,
    "modified": "2027-01-01T08:00:00Z",
}


def _fields(tool: str, *documents: Any) -> dict[str, Any]:
    result = project_read_result(tool, _blocks(*documents))
    assert SECRET not in json.dumps(result)
    return result["fields"]


def test_files_list_and_search_return_bounded_fields() -> None:
    assert _fields("files_list", [_file_row()])["items"] == [FILE_ITEM]
    found = _fields(
        "files_search",
        {
            "search_mode": "name_only",
            "full_text_active": False,
            "notice": SECRET,
            "files": [_file_row(excerpts=[SECRET])],
        },
    )
    assert found["items"] == [FILE_ITEM]
    assert found["search_mode"] == "name_only"
    assert found["titles_are_untrusted_data"] is True


def test_files_tree_links_parents_without_paths() -> None:
    folder = {"name": "docs", "path": f"{SECRET}/docs", "isDir": True}
    child = {"name": "a.txt", "path": f"{SECRET}/docs/a.txt", "isDir": False}
    fields = _fields(
        "files_tree",
        {"path": SECRET, "entries": [folder, child], "truncated": True},
    )
    assert fields["items"][1] == {"title": "a.txt", "is_dir": False, "parent_index": 0}
    assert fields["source_truncated"] is True


def test_calendar_events_drop_details() -> None:
    event = {
        "uid": SECRET,
        "summary": "standup",
        "start": "2027-01-04T01:00:00.000Z",
        "end": "2027-01-04T01:30:00.000Z",
        "location": SECRET,
        "description": SECRET,
        "allDay": False,
        "calendar": SECRET,
        "alarms": [SECRET],
    }
    fields = _fields("calendar_list_events", [event], {"truncated": True, "limit": 1})
    assert fields["items"] == [
        {
            "title": "standup",
            "start": event["start"],
            "end": event["end"],
            "all_day": False,
        }
    ]
    assert fields["source_truncated"] is True


def test_availability_returns_counts_without_participants() -> None:
    fields = _fields(
        "calendar_check_availability",
        {
            "start": "2027-01-04T01:00:00Z",
            "end": "2027-01-04T02:00:00Z",
            "timezone": SECRET,
            "participants": [{"participant": SECRET, "status": "busy"}],
            "complete": True,
        },
    )
    assert fields["participant_counts"] == {"free": 0, "busy": 1, "unknown": 0}


def test_suggestions_and_calendars_return_bounded_fields() -> None:
    window = {"start": "2027-01-04T01:00:00Z", "end": "2027-01-04T02:00:00Z"}
    fields = _fields(
        "calendar_suggest_times",
        {
            "suggestions": [window],
            "partial": False,
            "truncated": False,
            "continuation": SECRET,
        },
    )
    assert fields["items"] == [window]
    calendar = {"name": "team", "path": SECRET, "owner": SECRET, "writable": True}
    for tool in ("calendar_list_calendars", "tasks_list_calendars"):
        assert _fields(tool, [calendar])["items"] == [
            {"title": "team", "writable": True}
        ]


def test_tasks_drop_bodies_and_identifiers() -> None:
    task = {
        "uid": SECRET,
        "summary": "send report",
        "description": SECRET,
        "status": "NEEDS-ACTION",
        "priority": 1,
        "due": "2027-01-05",
        "categories": [SECRET],
        "etag": SECRET,
        "icalendar": SECRET,
    }
    item = {
        "title": "send report",
        "status": "NEEDS-ACTION",
        "priority": 1,
        "due": "2027-01-05",
    }
    listed = _fields(
        "tasks_list_tasks", {"tasks": [task], "hasMore": False, "note": SECRET}
    )
    assert listed["items"] == [item]
    assert _fields("tasks_read_task", task)["items"] == [item]


@pytest.mark.parametrize(
    "content",
    [
        (),
        _text("not json " + SECRET),
        _text('[{"name":"a","name":"b","isDir":false}]'),
        _blocks([_file_row(), {"name": SECRET}]),
        _blocks([_file_row()], [_file_row()]),
        ({"type": "resource", "text": "[]"},),
        _blocks({"name": SECRET}),
    ],
)
def test_unexpected_shape_returns_nothing(content: tuple) -> None:
    assert project_read_result("files_list", content)["fields"] == {}


@pytest.mark.parametrize(
    "name",
    [
        "password synthetic",
        "客户密码清单",
        "https://example.invalid/s/synthetic",
        "someone@example.com",
        "card " + "1234 " * 4,
        "key " + "a1b2" * 8,
    ],
)
def test_sensitive_looking_titles_are_masked(name: str) -> None:
    item = _fields("files_list", [_file_row(name=name)])["items"][0]
    assert item["masked"] is True
    assert item["title"] != name
    for fragment in ("synthetic", "客户", "example", "1234 1234", "a1b2a1b2"):
        assert fragment not in item["title"]


def test_items_are_limited_by_count_and_size() -> None:
    fields = _fields("files_list", [_file_row()] * (MAX_ITEMS + 1))
    assert len(fields["items"]) == MAX_ITEMS
    assert fields["total"] == MAX_ITEMS + 1
    assert fields["truncated"] is True
    wide = _fields("files_list", [_file_row(name="汉 " * 100)] * MAX_ITEMS)
    assert len(json.dumps(wide, ensure_ascii=False).encode()) < 16 * 1024


PRIVATE = {
    key: SECRET
    for key in (
        "description",
        "content",
        "text",
        "preview",
        "snippet",
        "subject",
        "email",
        "uid",
        "id_token",
        "url",
        "path",
        "owner",
        "displayName",
        "token",
        "message",
    )
}
WHEN = "2027-01-04T01:00:00+00:00"


def _row(**values: Any) -> dict[str, Any]:
    return {**PRIVATE, **values}


#: tool -> (synthetic upstream document, one expected field)
APP_CASES: dict[str, tuple[Any, tuple[str, Any]]] = {
    "activity_list_events": (
        {
            "items": [_row(app="files", datetime=WHEN)],
            "truncated": True,
            "partial": True,
        },
        ("has_more", True),
    ),
    "availability_read_absence": (
        {"configured": True, "absence": _row(state="upcoming")},
        ("state", "upcoming"),
    ),
    "collectives_list": (
        {"collectives": [_row(name="team")], "next_cursor": SECRET},
        ("has_more", True),
    ),
    "collectives_list_members": (
        {
            "members": [_row(level="admin")],
            "you_can_manage": False,
            "next_cursor": None,
        },
        ("level_counts", {"admin": 1}),
    ),
    "collectives_pages": (
        {"pages": [_row(title="home")], "next_cursor": None},
        ("total", 1),
    ),
    "collectives_search": (
        {"pages": [_row(title="home")], "next_cursor": None},
        ("has_more", False),
    ),
    "contacts_list_addressbooks": ([_row(name="book", writable=True)], ("total", 1)),
    "contacts_search_contacts": (
        {"contacts": [_row(name=SECRET)], "hasMore": False, "nextOffset": None},
        ("count", 1),
    ),
    "deck_followup_cards": (
        {
            "groups": [
                {
                    "assignee": SECRET,
                    "cards": [
                        _row(
                            id=1,
                            title="task",
                            archived=False,
                            overdue=True,
                            assignedUsers=[_row()],
                        )
                    ],
                }
            ]
            * 2,
            "truncated": False,
        },
        ("total", 1),
    ),
    "deck_list_boards": (
        {"boards": [_row(title="board", archived=False)], "truncated": False},
        ("total", 1),
    ),
    "deck_list_card_files": ({"items": [_row()]}, ("count", 1)),
    "deck_list_cards": (
        {
            "cards": [
                _row(title="card", archived=False, overdue=False, assignedUsers=[])
            ],
            "limit": 50,
            "offset": 0,
            "total": 1,
        },
        ("source_total", 1),
    ),
    "deck_list_labels": (
        {"labels": [_row(title="label")], "limit": 50, "offset": 0, "total": None},
        ("total", 1),
    ),
    "deck_list_stacks": (
        {"stacks": [_row(title="todo", cardsCount=2)], "truncated": False},
        ("total", 1),
    ),
    "deck_read_card": (
        _row(title="card", archived=False, overdue=False, assignedUsers=[]),
        ("total", 1),
    ),
    "deck_read_card_dependencies": (
        {"nodes": [_row()], "edges": [], "complete": True},
        ("node_count", 1),
    ),
    "files_list_shares": (
        {"shares": [_row(type="link", permission="view", hasPassword=True)]},
        ("total", 1),
    ),
    "files_list_tags": ({"path": SECRET, "tags": [_row(name="tag")]}, ("total", 1)),
    "files_read_comments": (
        {"comments": [_row(unread=True)], "next_offset": None},
        ("unread_count", 1),
    ),
    "files_versions_list": (
        {"versions": [_row(timestamp=WHEN, size=1)], "truncated": False},
        ("total", 1),
    ),
    "forms_list_forms": (
        {"untrusted": {"forms": [_row(title="form", state=0)]}, "hasMore": False},
        ("total", 1),
    ),
    "forms_list_submissions": (
        {"untrusted": {"submissions": [_row()]}, "hasMore": True},
        ("count", 1),
    ),
    "forms_read_form": (
        {
            "untrusted": {
                "form": _row(title="form", questions=[_row(type="short")]),
            }
        },
        ("question_type_counts", {"short": 1}),
    ),
    "mail_list_accounts": ({"accounts": [_row(name=SECRET)]}, ("count", 1)),
    "mail_list_mailboxes": (
        {
            "account": _row(),
            "mailboxes": [_row(name=SECRET, special="inbox", unread=2)],
            "hasMore": False,
        },
        ("items", [{"role": "inbox", "unread": 2}]),
    ),
    "mail_list_messages": (
        {"messages": [_row(unread=True)], "hasMore": False},
        ("unread_count", 1),
    ),
    "mail_read_thread": (
        {"messages": [_row()], "threadSize": 2, "truncated": True},
        ("thread_size", 2),
    ),
    "mail_search_messages": (
        {"messages": [_row(flagged=True)], "hasMore": False},
        ("flagged_count", 1),
    ),
    "notes_list": ([_row(title="note", modified=1)], ("total", 1)),
    "notes_search": ([_row(title="note", modified=1)], ("total", 1)),
    "notifications_list": (
        {
            "items": [_row(app="files", datetime=WHEN)],
            "truncated": False,
            "partial": True,
        },
        ("total", 1),
    ),
    "polls_list_polls": (
        {"polls": [_row(title="poll", type="textPoll")], "hasMore": False},
        ("total", 1),
    ),
    "polls_read_poll": (
        {"poll": _row(title="poll"), "options": [_row()], "hasMore": False},
        ("option_count", 1),
    ),
    "status_read_own": (
        _row(configured=True, status="away"),
        ("status", "away"),
    ),
    "tables_list_columns": (
        {"columns": [_row(title="column", type="text", mandatory=False)]},
        ("total", 1),
    ),
    "tables_list_rows": (
        {"rows": [_row()], "hasMore": False, "truncatedCells": 0},
        ("count", 1),
    ),
    "tables_list_tables": (
        {"tables": [_row(title="table", archived=False)], "hasMore": False},
        ("total", 1),
    ),
    "tables_list_views": (
        {"views": [_row(title="view", columnCount=3)], "hasMore": False},
        ("total", 1),
    ),
    "talk_list_conversations": (
        {"conversations": [_row(type=2, unreadMessages=3)]},
        ("unread_message_count", 3),
    ),
    "talk_list_unread": (
        {
            "conversations": [_row(type=1, unreadMessages=1)],
            "nextCursor": SECRET,
        },
        ("has_more", True),
    ),
    "talk_read_messages": ({"messages": [_row()]}, ("count", 1)),
    "talk_read_unread": (
        {"conversation": _row(), "messages": [_row()], "nextCursor": None},
        ("count", 1),
    ),
    "users_search": ([_row(type="user")], ("type_counts", {"user": 1})),
}


@pytest.mark.parametrize("tool", sorted(APP_CASES))
def test_app_tools_return_states_and_counts_only(tool: str) -> None:
    document, (key, expected) = APP_CASES[tool]
    assert _fields(tool, document)[key] == expected


def test_log_tools_use_structured_content() -> None:
    scan = {"truncated": False, "scanned": 2, "nextOffset": None}
    listed = project_read_result(
        "logs_list",
        _text(SECRET),
        {"entries": [_row(level="error", user=SECRET)], "scan": scan},
    )
    analyzed = project_read_result(
        "logs_analyze",
        _text(SECRET),
        {"summary": {"matched": 1, "byLevel": {"error": 1}}, "scan": scan},
    )
    assert SECRET not in json.dumps([listed, analyzed])
    assert listed["fields"]["level_counts"] == {"error": 1}
    assert analyzed["fields"]["level_counts"] == {"error": 1}
    assert project_read_result("logs_list", _text(SECRET))["fields"] == {}


def test_every_projected_tool_has_a_synthetic_case() -> None:
    file_calendar_task = {
        "files_list",
        "files_tree",
        "files_search",
        "calendar_list_calendars",
        "calendar_list_events",
        "calendar_check_availability",
        "calendar_suggest_times",
        "tasks_list_calendars",
        "tasks_list_tasks",
        "tasks_read_task",
    }
    logs = {"logs_list", "logs_analyze"}
    assert set(APP_CASES) | file_calendar_task | logs | PAGE_ONLY == set(
        READ_PROJECTIONS
    )


def test_unknown_tool_is_refused() -> None:
    with pytest.raises(KeyError):
        project_read_result("files_delete", ())


def test_view_limits_text_and_renames_attachments() -> None:
    data = base64.b64encode(b"synthetic").decode()
    view = build_read_view(
        ToolCallOutcome(
            is_error=False,
            content=(
                {"type": "text", "text": "x" * (MAX_VIEW_TEXT_CHARS + 1)},
                {"type": "image", "mimeType": "image/svg+xml", "data": data},
                {"type": "resource", "resource": {"uri": SECRET, "blob": data}},
                {"type": "resource_link", "uri": SECRET},
            ),
        )
    )
    assert len(view.texts[0]) == MAX_VIEW_TEXT_CHARS
    assert [name for name, _ in view.downloads] == [
        "attachment-1.bin",
        "attachment-2.bin",
    ]
    assert view.incomplete
    assert SECRET not in repr(view)


def test_page_escapes_content_and_forces_download() -> None:
    data = base64.b64encode(b"synthetic").decode()
    view = build_read_view(
        ToolCallOutcome(
            is_error=False,
            content=(
                {"type": "text", "text": "<script>synthetic</script>"},
                {"type": "image", "mimeType": "text/html", "data": data},
            ),
        )
    )
    response = aweb._page(200, "completed", "ok", view=view)  # noqa: SLF001
    body = response.body.decode()
    assert "<script>" not in body
    assert "&lt;script&gt;" in body
    assert "data:application/octet-stream;base64," in body
    assert "text/html;base64" not in body
    assert response.headers["cache-control"] == "no-store"


def test_read_path_accepts_only_read_ids() -> None:
    assert aweb.aweb_read_path("rdh_synthetic").endswith("/reads/rdh_synthetic")
    with pytest.raises(ValueError):
        aweb.aweb_read_path("hof_synthetic")


@pytest.mark.parametrize("value", ["", "false", "1", "yes"])
def test_read_switch_is_off_unless_exactly_true(value: str) -> None:
    assert not is_aweb_read_enabled({})
    assert not is_aweb_read_enabled({ENABLE_NEXTCLOUD_AWEB_READ_ENV: value})
    assert is_aweb_read_enabled({ENABLE_NEXTCLOUD_AWEB_READ_ENV: "true"})


def test_rejection_messages_keep_read_and_write_guidance_apart() -> None:
    closed = aweb.AWebRejected("handoff_closed", status_code=410)
    unknown = aweb.AWebRejected(
        "write_result_unknown", status_code=409, write_outcome_unknown=True
    )
    message = aweb._rejection_message  # noqa: SLF001
    assert "新的幂等键" in message(closed, "default", read=True)
    assert "原幂等键" in message(closed, "default")
    assert "请勿重复提交" in message(unknown, "default")


@pytest.mark.parametrize(
    "name",
    [
        "a" * 1025,
        "x" * (16 * 1024 * 1024),
        # Short before NFKC, long after it.
        "\ufdfa" * 100,
        "a" * 1020 + " token",
    ],
    ids=["just-over", "huge", "expands", "secret-at-end"],
)
def test_overlong_titles_are_withheld_whole(name: str) -> None:
    [item] = _fields("files_list", [_file_row(name=name)])["items"]
    assert (item["title"], item["masked"]) == ("[withheld]", True)


def test_title_at_the_input_limit_is_still_processed() -> None:
    [item] = _fields("files_list", [_file_row(name="ab " * 341 + "c")])["items"]
    assert item["title"] != "[withheld]"
    assert item["cut"] is True


@pytest.mark.parametrize(
    ("name", "title"),
    [
        ("see https://example.invalid/a now", "see [masked] now"),
        ("12+https://example.invalid/a", "12+[masked]"),
        ("_ftp://example.invalid", "_[masked]"),
        ("mail a.b@example.com now", "mail [masked] now"),
        ("x/a@b@c", "x/[masked]@c"),
    ],
)
def test_url_and_email_masking_is_unchanged(name: str, title: str) -> None:
    [item] = _fields("files_list", [_file_row(name=name)])["items"]
    assert (item["title"], item["masked"]) == (title, True)
