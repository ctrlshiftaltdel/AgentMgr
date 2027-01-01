"""Judge what a confirmed Nextcloud write actually did (#233).

Upstream 1.4.0 often answers without the MCP error flag although it wrote
nothing, wrote only part, or cannot tell.  Only ``done`` may complete a task.
``refused`` means nothing was written.  ``uncertain`` must be reconciled by a
person and is never resent.  Direct-upload tools are judged elsewhere.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from app.integrations.nextcloud import ToolCallOutcome
from app.tasks.connectors.nextcloud_poll_receipts import (
    POLL_DONE_STATUS,
    Verdict,
    judge_poll_receipt,
)

__all__ = ["judge_write_receipt"]

#: JSON-RPC codes raised before a tool runs.
_PRE_EXECUTION_CODES = frozenset({-32700, -32600, -32601, -32602})

#: Upstream answers these writes with the native CardDAV HTTP status.
_NUMERIC_STATUSES: Mapping[str, int] = {
    "contacts_create_contact": 201,
    "contacts_edit_contact": 204,
}
_REFUSED_STATUSES = frozenset({"refused", "not_applied"})
_UNPROVEN_STATUSES = frozenset(
    "partial uncertain unconfirmed unverified different stopped preserved".split()
)
_TABLE_SCHEMA_TOOLS = frozenset(
    {
        "tables_create_column",
        "tables_create_table",
        "tables_create_view",
        "tables_share_node",
        "tables_unshare_node",
        "tables_update_column",
        "tables_update_table",
        "tables_update_view",
    }
)
#: Tools whose success is proven only by one of these ``status`` values.
_DONE_STATUSES: Mapping[str, frozenset[str]] = {
    "files_delete": frozenset(
        {"removed_observed_in_trash", "removed_destination_unconfirmed"}
    ),
    "forms_create_form": frozenset({"complete"}),
    "routines_create_mail_card": frozenset({"completed"}),
    "routines_create_meeting": frozenset({"completed"}),
    **{name: frozenset({"observed"}) for name in _TABLE_SCHEMA_TOOLS},
}
#: Same for ``outcome``.  The second value also needs ``verified``.
_DONE_OUTCOMES: Mapping[str, tuple[frozenset[str], bool]] = {
    "files_create": (frozenset({"saved"}), True),
    "files_edit": (frozenset({"replaced"}), True),
    "files_replace": (frozenset({"replaced"}), True),
    "mail_save_attachment": (frozenset({"saved", "replaced"}), True),
    # ``sentNotCopied`` was sent; sending again would duplicate the message.
    "mail_send_message": (frozenset({"sent", "sentNotCopied"}), False),
    "notifications_dismiss": (frozenset({"dismissed", "absent"}), False),
}


def _document(outcome: ToolCallOutcome) -> Mapping[str, Any] | None:
    """The receipt: the first text block as JSON, else the structured content."""
    try:
        parsed = json.loads(outcome.content[0]["text"])
    except (IndexError, KeyError, TypeError, ValueError):
        parsed = None
    if isinstance(parsed, Mapping):
        return parsed
    return outcome.structured_content


def judge_write_receipt(tool_name: str, outcome: ToolCallOutcome) -> Verdict:
    """Judge the upstream answer to one confirmed write."""
    if outcome.is_error:
        if outcome.error_kind == "jsonrpc_error":
            return (
                "refused"
                if outcome.jsonrpc_code in _PRE_EXECUTION_CODES
                else "uncertain"
            )
        # Poll tool errors happen before the write.  Elsewhere an error can
        # follow it (a lost SMTP connection, an unexpected exception).
        return "refused" if tool_name in POLL_DONE_STATUS else "uncertain"
    document = _document(outcome)
    if tool_name in POLL_DONE_STATUS:
        return judge_poll_receipt(tool_name, document)
    if not isinstance(document, Mapping):
        return "uncertain"
    # For example a shared target that still needs ``confirm_shared``.
    if document.get("requiresConfirmation") is True:
        return "refused"
    if _has_malformed_verdict_field(tool_name, document):
        return "uncertain"
    status = document.get("status")
    result = document.get("outcome")
    if status in _REFUSED_STATUSES or result in ("refused", "notSent"):
        return "refused"

    if tool_name in _DONE_OUTCOMES:
        done, needs_verified = _DONE_OUTCOMES[tool_name]
        proven = result in done and (
            not needs_verified or document.get("verified") is True
        )
        return "done" if proven else "uncertain"
    if tool_name.startswith(("forms_", "collectives_")) and (
        status == "not_attempted" and document.get("nativeCallAttempted") is False
    ):
        return "done"  # The requested state already holds.
    if tool_name in _DONE_STATUSES:
        return "done" if status in _DONE_STATUSES[tool_name] else "uncertain"
    if tool_name.startswith(("forms_", "collectives_")):
        return "done" if status == "applied" else "uncertain"
    return "uncertain" if _reports_shortfall(tool_name, document) else "done"


def _has_malformed_verdict_field(tool_name: str, document: Mapping[str, Any]) -> bool:
    """Whether ``status`` or ``outcome`` is present with an unexpected type.

    The receipt is untrusted: a list or object cannot be looked up in a set, and
    no such value may count as success.
    """
    if "outcome" in document and not isinstance(document["outcome"], str):
        return True
    if "status" not in document or isinstance(document["status"], str):
        return False
    status = document["status"]
    return not (type(status) is int and status == _NUMERIC_STATUSES.get(tool_name))


def _reports_shortfall(tool_name: str, document: Mapping[str, Any]) -> bool:
    """Whether a receipt without a fixed success value admits a gap."""
    status = document.get("status")
    if isinstance(status, str) and status in _UNPROVEN_STATUSES:
        return True
    if document.get("outcome") in ("uncertain", "partial"):
        return True
    if document.get("confirmed") in (False, "probable"):
        return True
    if document.get("partial") is True:
        return True
    if any(
        document.get(key) is False
        for key in ("added", "captionSent", "complete", "deleted", "ok", "saved", "verified")
    ):
        return True
    if any(
        document.get(key)
        for key in ("conflicts", "error", "failed", "invitations_failed", "not_copied")
    ):
        return True
    if "idAfter" in document and document["idAfter"] is None:
        return True
    pending = document.get("pending")
    if isinstance(pending, Mapping) and any(pending.values()):
        return True
    # Deck reports a missed assignee or label only as a warning.
    if tool_name.startswith("deck_") and document.get("warnings"):
        return True
    alarm = document.get("alarmReceipt")
    return isinstance(alarm, Mapping) and alarm.get("status") != "applied"
