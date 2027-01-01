"""Per-tool projection, one-off view and A-Web read routes (#229).

Pure tests with synthetic data only: no database and no network.
"""

from __future__ import annotations

import base64
import json

import pytest

from app.governance.nextcloud_tool_map import TOOL_MAPPINGS
from app.integrations.nextcloud import ToolCallOutcome
from app.integrations.nextcloud_b2 import aweb
from app.integrations.nextcloud_b2.factory import (
    ENABLE_NEXTCLOUD_AWEB_READ_ENV,
    is_aweb_read_enabled,
)
from app.integrations.nextcloud_b2.read_projection import (
    MAX_COUNT,
    READ_PROJECTIONS,
    project_read_result,
)
from app.integrations.nextcloud_b2.read_view import (
    MAX_VIEW_TEXT_CHARS,
    build_read_view,
)

SECRET = "synthetic-sensitive-value"


def test_projection_covers_exactly_the_read_tools() -> None:
    reads = {m.upstream_tool_name for m in TOOL_MAPPINGS if m.operation == "read"}
    assert set(READ_PROJECTIONS) == reads
    assert len(reads) == 69


@pytest.mark.parametrize("tool", sorted(READ_PROJECTIONS))
def test_unlisted_output_never_leaves(tool: str) -> None:
    result = project_read_result(
        tool,
        {
            SECRET: SECRET,
            "files": [{"name": SECRET}],
            "search_mode": SECRET,
            "full_text_active": SECRET,
        },
    )
    assert SECRET not in json.dumps(result)


def test_files_search_returns_bounded_fields() -> None:
    result = project_read_result(
        "files_search",
        {
            "files": [{}] * (MAX_COUNT + 1),
            "full_text_active": False,
            "search_mode": "name",
        },
    )
    assert result["fields"] == {
        "result_count": MAX_COUNT,
        "full_text_active": False,
        "search_mode": "name",
    }


def test_unknown_tool_is_refused() -> None:
    with pytest.raises(KeyError):
        project_read_result("files_delete", {})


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
