"""Judge the receipts of confirmed Nextcloud poll writes (#233).

Upstream 1.4.0 reports ``partial`` and ``uncertain`` without the MCP error flag,
so the receipt status is the only proof of success.  MCP errors and transport
faults are judged by the caller.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Literal

Verdict = Literal["done", "refused", "uncertain"]

#: The one receipt status of each tool that proves the write finished.
POLL_DONE_STATUS: Mapping[str, str] = MappingProxyType(
    {
        "polls_create_poll": "created",
        "polls_add_option": "applied",
        "polls_add_share": "applied",
        "polls_invite_share": "applied",
        "polls_remove_option": "applied",
        "polls_reorder_options": "applied",
        "polls_restore_option": "applied",
        "polls_set_poll_state": "applied",
        "polls_update_option": "applied",
        "polls_update_poll": "applied",
        "polls_update_share": "applied",
    }
)


def judge_poll_receipt(tool_name: str, document: Mapping[str, Any] | None) -> Verdict:
    """Return the verdict of one parsed receipt; anything unrecognised is uncertain.

    No 1.4.0 poll receipt status proves that nothing was written, so this never
    returns ``refused``.
    """
    done = POLL_DONE_STATUS.get(tool_name)
    if done is None or not isinstance(document, Mapping):
        return "uncertain"
    return "done" if document.get("status") == done else "uncertain"
