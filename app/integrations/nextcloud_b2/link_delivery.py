"""One-time transfer links on the A-Web page, sandbox test account only (#233).

``files_upload`` and ``files_checkout`` answer with bearer links: whoever holds
one can use it once, without logging in.  Delivery is off unless the switch, the
sandbox Nextcloud URL and the dedicated test account are all configured.  Links
live only for the callback response that renders them; they are never stored or
logged.  See docs/operations/nextcloud-link-delivery.md.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import SplitResult, urlsplit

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
from app.tasks.connectors.nextcloud_link_receipts import (
    CHECKOUT_PATH,
    TransferLinks,
    parse_transfer_links,
)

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


@dataclass(frozen=True)
class LinkDeliveryPolicy:
    netloc: str
    checkout_paths: tuple[str, ...]
    test_uid: str = field(repr=False)

    def allows(self, session: Session, employee_id: int) -> bool:
        return is_sole_test_account(session, employee_id, self.test_uid)

    def parse(self, tool_name: str, outcome: ToolCallOutcome) -> TransferLinks | None:
        """All expected links, each on the sandbox checkout route, or ``None``."""
        return parse_transfer_links(tool_name, outcome, allows=self._on_sandbox)

    def _on_sandbox(self, parts: SplitResult) -> bool:
        root, _, _token = parts.path.rpartition(CHECKOUT_PATH)
        return (
            parts.netloc == self.netloc
            and root + CHECKOUT_PATH in self.checkout_paths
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
        checkout_paths=(root + CHECKOUT_PATH, root + "/index.php" + CHECKOUT_PATH),
        test_uid=gate.test_uid,
    )
