"""One-off trusted-page view of a Nextcloud read result (#229).

The view holds sensitive upstream data.  It lives only for the callback
response that renders it and is never stored or logged.  The page escapes text;
binary blocks become octet-stream downloads, so nothing from upstream is
rendered as active content.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from app.integrations.nextcloud import ToolCallOutcome

__all__ = [
    "MAX_VIEW_BINARY_CHARS",
    "MAX_VIEW_TEXT_CHARS",
    "ReadView",
    "build_read_view",
]

MAX_VIEW_TEXT_CHARS = 512 * 1024
#: Base64 characters of all downloads on one page.
MAX_VIEW_BINARY_CHARS = 8 * 1024 * 1024


@dataclass(frozen=True)
class ReadView:
    texts: tuple[str, ...] = field(default=(), repr=False)
    #: (server-chosen file name, base64 data)
    downloads: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    incomplete: bool = False


def build_read_view(outcome: ToolCallOutcome) -> ReadView:
    texts: list[str] = []
    downloads: list[tuple[str, str]] = []
    text_room = MAX_VIEW_TEXT_CHARS
    binary_room = MAX_VIEW_BINARY_CHARS
    incomplete = False

    def add_text(value: str) -> None:
        nonlocal text_room, incomplete
        if len(value) > text_room:
            incomplete = True
        if text_room > 0:
            texts.append(value[:text_room])
            text_room -= len(texts[-1])

    def add_binary(value: str) -> None:
        nonlocal binary_room, incomplete
        if len(value) > binary_room:
            incomplete = True
            return
        try:
            base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            incomplete = True
            return
        binary_room -= len(value)
        downloads.append((f"attachment-{len(downloads) + 1}.bin", value))

    for block in outcome.content:
        item: Any = block
        if block.get("type") == "resource" and isinstance(
            block.get("resource"), Mapping
        ):
            item = block["resource"]
        if isinstance(item.get("text"), str):
            add_text(item["text"])
        elif isinstance(item.get("data"), str):
            add_binary(item["data"])
        elif isinstance(item.get("blob"), str):
            add_binary(item["blob"])
        else:
            incomplete = True
    if outcome.structured_content is not None:
        add_text(
            json.dumps(outcome.structured_content, ensure_ascii=False, indent=2)
        )
    return ReadView(tuple(texts), tuple(downloads), incomplete)
