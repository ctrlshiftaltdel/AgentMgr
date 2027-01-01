"""Whether a ``files_upload`` / ``files_checkout`` answer really issued links (#240).

An issued link says nothing about a transfer: nothing has been uploaded or
downloaded yet.  Both the direct entry and the A-Web relay read receipts here.
The shapes follow upstream 1.4.0.  Pure: no database and no network.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import SplitResult, urlsplit

from app.integrations.nextcloud import ToolCallOutcome
from app.tasks.connectors.nextcloud_receipts import (
    receipt_contradicts,
    reports_shortfall,
)

__all__ = [
    "CHECKOUT_PATH",
    "TransferLinks",
    "mentions_transfer_link",
    "parse_transfer_links",
]

CHECKOUT_PATH = "/apps/mcp/checkout/"
_EXPIRY_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
#: tool -> (expiry field, ((link field, upstream token kind), ...))
_RESULT_FIELDS = {
    "files_upload": ("expiresAt", (("uploadUrl", "c"),)),
    "files_checkout": ("expires_at", (("download_url", "d"), ("upload_url", "u"))),
}


@dataclass(frozen=True)
class TransferLinks:
    """The only upstream fields a page may show."""

    expires_at: str
    upload_url: str = field(repr=False)
    download_url: str | None = field(default=None, repr=False)


def _checkout_link(url: object, kind: str) -> SplitResult | None:
    """The parts of a well-formed single-use checkout link of ``kind``."""
    if (
        not isinstance(url, str)
        or len(url) > 2048
        or any(ch in "?#%\\" or not "!" <= ch <= "~" for ch in url)
    ):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        return None
    if any(segment in (".", "..") for segment in parts.path.split("/")):
        return None
    _root, found, token = parts.path.rpartition(CHECKOUT_PATH)
    pattern = f"ncmcp_co_{kind}_[A-Za-z0-9_-]{{16,200}}"
    if not found or not re.fullmatch(pattern, token):
        return None
    return parts


def parse_transfer_links(
    tool_name: str,
    outcome: ToolCallOutcome,
    *,
    allows: Callable[[SplitResult], bool] | None = None,
) -> TransferLinks | None:
    """All links the tool must hand out, or ``None``.

    An error flag, a contradiction, a status, a confirmation request or any
    admitted gap rejects the answer, even next to well-formed links.  ``allows``
    narrows where a link may point.  Other fields are dropped: ``curl`` and
    ``message`` may embed a link.
    """
    if outcome.is_error or tool_name not in _RESULT_FIELDS:
        return None
    if receipt_contradicts(outcome):
        return None
    expiry_field, link_fields = _RESULT_FIELDS[tool_name]
    try:
        (block,) = outcome.content
        document = json.loads(block["text"])
        expires_at = document[expiry_field]
        links = {name: document[name] for name, _kind in link_fields}
    except (ValueError, KeyError, TypeError):
        return None
    if (
        "status" in document
        or "outcome" in document
        or document.get("requiresSharedConfirmation") not in (None, False)
        or reports_shortfall(tool_name, document)
    ):
        return None
    if not isinstance(expires_at, str) or not _EXPIRY_RE.fullmatch(expires_at):
        return None
    for name, kind in link_fields:
        parts = _checkout_link(links[name], kind)
        if parts is None or (allows is not None and not allows(parts)):
            return None
    return TransferLinks(
        expires_at=expires_at,
        upload_url=links.get("upload_url") or links["uploadUrl"],
        download_url=links.get("download_url"),
    )


def mentions_transfer_link(outcome: ToolCallOutcome) -> bool:
    """Whether any part of the answer carries a link field, valid or not."""
    names = {name for _, fields in _RESULT_FIELDS.values() for name, _ in fields}
    texts = [str(block.get("text", "")) for block in outcome.content]
    texts.append(json.dumps(outcome.structured_content, default=str))
    return any(f'"{name}"' in text for name in names for text in texts)
