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
    reads = {m.upstream_tool_name for m in TOOL_MAPPINGS if m.operation == "read"}
    assert set(READ_PROJECTIONS) == reads
    assert len(reads) == 69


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


UNVERIFIED = sorted(t for t, projector in READ_PROJECTIONS.items() if not projector)


def test_only_verified_tools_have_a_projector() -> None:
    assert len(UNVERIFIED) == 59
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
        "someone@example.invalid",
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
