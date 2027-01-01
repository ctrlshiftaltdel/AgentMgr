"""One-time transfer links on the A-Web page, sandbox test account only (#233).

``files_upload`` and ``files_checkout`` answer with bearer links: whoever holds
one can use it once, without logging in.  Delivery is off unless the switch, the
sandbox Nextcloud URL and the dedicated test account are all configured.  Links
live only for the callback response that renders them; they are never stored or
logged.  See docs/operations/nextcloud-link-delivery.md.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.governance.nextcloud_link_gate import (
    ENV_LINK_DELIVERY_ENABLED,
    ENV_LINK_DELIVERY_SANDBOX_URL,
    ENV_LINK_DELIVERY_TEST_UID,
    LINK_TOOLS,
    is_sole_test_account,
    link_delivery_gate_from_env,
)
from app.integrations.nextcloud import ToolCallOutcome

__all__ = [
    "ENV_LINK_DELIVERY_ENABLED",
    "ENV_LINK_DELIVERY_SANDBOX_URL",
    "ENV_LINK_DELIVERY_TEST_UID",
    "LINK_TOOLS",
    "LinkDeliveryPolicy",
    "TransferLinks",
    "link_delivery_from_env",
]

_AUTHORIZE_PATH = "/apps/mcp/oauth/authorize"
_CHECKOUT_PATH = "/apps/mcp/checkout/"
_EXPIRY_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
#: tool -> (expiry field, ((link field, upstream token kind), ...))
_RESULT_FIELDS = {
    "files_upload": ("expiresAt", (("uploadUrl", "c"),)),
    "files_checkout": ("expires_at", (("download_url", "d"), ("upload_url", "u"))),
}


@dataclass(frozen=True)
class TransferLinks:
    """The only upstream fields the page may show."""

    expires_at: str
    upload_url: str = field(repr=False)
    download_url: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class LinkDeliveryPolicy:
    netloc: str
    checkout_paths: tuple[str, ...]
    test_uid: str = field(repr=False)

    def allows(self, session: Session, employee_id: int) -> bool:
        return is_sole_test_account(session, employee_id, self.test_uid)

    def parse(self, tool_name: str, outcome: ToolCallOutcome) -> TransferLinks | None:
        """All expected links, each on the sandbox checkout route, or ``None``.

        ``curl``, ``message`` and every other field are dropped: they may embed
        a link.
        """
        if outcome.is_error or tool_name not in _RESULT_FIELDS:
            return None
        expiry_field, link_fields = _RESULT_FIELDS[tool_name]
        try:
            (block,) = outcome.content
            document = json.loads(block["text"])
            expires_at = document[expiry_field]
            links = {name: document[name] for name, _kind in link_fields}
        except (ValueError, KeyError, TypeError):
            return None
        if not isinstance(expires_at, str) or not _EXPIRY_RE.fullmatch(expires_at):
            return None
        if not all(self._valid(links[name], kind) for name, kind in link_fields):
            return None
        return TransferLinks(
            expires_at=expires_at,
            upload_url=links.get("upload_url") or links["uploadUrl"],
            download_url=links.get("download_url"),
        )

    def _valid(self, url: object, kind: str) -> bool:
        if (
            not isinstance(url, str)
            or len(url) > 2048
            or any(ch in "?#%\\" or not "!" <= ch <= "~" for ch in url)
        ):
            return False
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        if parts.scheme != "https" or parts.netloc != self.netloc:
            return False
        token = re.compile(f"ncmcp_co_{kind}_[A-Za-z0-9_-]{{16,200}}")
        return any(
            parts.path.startswith(prefix)
            and token.fullmatch(parts.path.removeprefix(prefix)) is not None
            for prefix in self.checkout_paths
        )


def link_delivery_from_env(
    authorize_url: str, environ: Mapping[str, str] | None = None
) -> LinkDeliveryPolicy | None:
    """The policy, or ``None`` (disabled) on any missing or inconsistent setting."""
    gate = link_delivery_gate_from_env(environ)
    # The operator names the sandbox; users must authorize against it.
    if gate is None or authorize_url != gate.sandbox_url + _AUTHORIZE_PATH:
        return None
    parts = urlsplit(gate.sandbox_url)
    root = parts.path.removesuffix("/index.php")
    return LinkDeliveryPolicy(
        netloc=parts.netloc,
        checkout_paths=(root + _CHECKOUT_PATH, root + "/index.php" + _CHECKOUT_PATH),
        test_uid=gate.test_uid,
    )
