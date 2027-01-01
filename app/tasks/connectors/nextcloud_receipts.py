"""Judge what a confirmed Nextcloud write actually did (#233, #240).

Upstream 1.4.0 often answers without the MCP error flag although it wrote
nothing, wrote only part, or cannot tell.  Only ``done`` may complete a task,
and only on the terminal evidence registered for that tool: an unknown tool or
shape is never a success.  ``refused`` means nothing was written.
``uncertain`` must be reconciled by a person and is never resent.
Direct-upload tools have no rule here.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from typing import Any

from app.integrations.nextcloud import ToolCallOutcome
from app.tasks.connectors.nextcloud_poll_receipts import (
    POLL_DONE_STATUS,
    Verdict,
    judge_poll_receipt,
)

__all__ = [
    "is_untouched_plan",
    "judge_write_receipt",
    "receipt_contradicts",
    "reports_shortfall",
]

Document = Mapping[str, Any]
Rule = Callable[[Document], bool]

#: JSON-RPC codes raised before a tool runs.
_PRE_EXECUTION_CODES = frozenset({-32700, -32600, -32601, -32602})

#: Upstream answers these writes with the native CardDAV HTTP status.
_NUMERIC_STATUSES: Mapping[str, int] = {
    "contacts_create_contact": 201,
    "contacts_edit_contact": 204,
}
_REFUSED_STATUSES = frozenset({"refused", "not_applied"})
_REFUSED_OUTCOMES = frozenset({"refused", "notSent"})
#: Values of ``status`` or ``outcome`` that never prove a finished write.  Matching
#: is case sensitive: a calendar task may legitimately be ``IN-PROCESS``.
_UNPROVEN_VALUES = frozenset(
    "partial uncertain unconfirmed unverified different stopped preserved "
    "queued pending accepted processing in_progress running scheduled submitted".split()
)

#: Tools that hand out bearer links, and what a link looks like in any string.
_LINK_TOOLS = frozenset({"files_upload", "files_checkout"})
_LINK_KEYS = frozenset({"uploadUrl", "upload_url", "download_url", "curl"})
_LINK_TOKEN = re.compile(r"ncmcp_co_[cdu]_[A-Za-z0-9_-]{16}")

#: Upstream 1.4.0 plans of these tools say with ``changed`` what confirming would do.
_PLANS_WITH_CHANGED = frozenset(
    {
        "collectives_edit",
        "deck_set_card_archived",
        "deck_set_card_done",
        "deck_update_label",
        "polls_create_poll",
    }
)
#: Likewise the membership a ``collectives_add_member`` plan would lead to.
_PLANNED_MEMBERSHIPS = ("invited", "member")


def _identifier(value: object) -> bool:
    """A positive integer; booleans and numeric strings do not count."""
    return type(value) is int and value > 0


def _texts(*keys: str) -> Rule:
    """Every key holds a non-empty string."""

    def rule(document: Document) -> bool:
        return all(
            isinstance(document.get(key), str) and bool(document[key]) for key in keys
        )

    return rule


def _true(*keys: str) -> Rule:
    def rule(document: Document) -> bool:
        return all(document.get(key) is True for key in keys)

    return rule


def _status(*values: str) -> Rule:
    def rule(document: Document) -> bool:
        return document.get("status") in values

    return rule


def _outcome(*values: str, verified: bool = False) -> Rule:
    def rule(document: Document) -> bool:
        return document.get("outcome") in values and (
            not verified or document.get("verified") is True
        )

    return rule


def _applied_or_unchanged(document: Document) -> bool:
    """Forms and Collectives: written, or the requested state already holds."""
    status = document.get("status")
    return status == "applied" or (
        status == "not_attempted" and document.get("nativeCallAttempted") is False
    )


def _file_written(expected: str, plain: Rule) -> Rule:
    """A verified ``outcome`` receipt, or the tool's own receipt without one."""
    verified = _outcome(expected, verified=True)

    def rule(document: Document) -> bool:
        if "outcome" in document or "verified" in document:
            return verified(document)
        return plain(document)

    return rule


def _created_file(document: Document) -> bool:
    return _texts("path", "etag")(document) and _identifier(document.get("fileId"))


def _edited_file(document: Document) -> bool:
    return _texts("path", "etag", "backup")(document) and isinstance(
        document.get("diff"), str
    )


def _folder(document: Document) -> bool:
    # ``created: false`` is a finished answer.  A shared parent that still needs
    # confirmation carries ``requiresConfirmation`` and was judged before this.
    created = document.get("created")
    if not _texts("path")(document) or type(created) is not bool:
        return False
    return created or not document.get("created_paths")


def _relocated(document: Document) -> bool:
    return _texts("to")(document) and _identifier(document.get("idAfter"))


def _moved_batch(document: Document) -> bool:
    moved = document.get("moved")
    return (
        _identifier(document.get("batch_id"))
        and isinstance(moved, list)
        and bool(moved)
    )


def _undone_batch(document: Document) -> bool:
    return (
        _identifier(document.get("batch_id"))
        and type(document.get("undone")) is int
        and document.get("conflicts") == []
    )


def _shared(document: Document) -> bool:
    action, changed = document.get("action"), document.get("changed")
    if action in ("create", "update"):
        return changed is True
    return action == "none" and changed is False


def _tagged(document: Document) -> bool:
    return _texts("path")(document) and type(document.get("assigned")) is bool


def _commented(document: Document) -> bool:
    return document.get("added") is True and isinstance(
        document.get("comment"), Mapping
    )


def _contact(status: int) -> Rule:
    def rule(document: Document) -> bool:
        received = document.get("status")
        return (
            _texts("uid", "uri")(document)
            and type(received) is int
            and received == status
        )

    return rule


def _note(document: Document) -> bool:
    return _identifier(document.get("id")) and _texts("etag")(document)


def _draft(document: Document) -> bool:
    # Upstream answers ``uid: null`` when Mail saved the draft without one.
    uid = document.get("uid")
    return (
        document.get("created") is True
        and _identifier(document.get("draftsMailboxId"))
        and "uid" in document
        and (uid is None or _identifier(uid))
    )


def _flags(document: Document) -> bool:
    return _identifier(document.get("messageId")) and isinstance(
        document.get("changed"), list
    )


def _mail_moved(document: Document) -> bool:
    # ``moved: false`` means the message already is in the destination.
    return (
        _identifier(document.get("messageId")) and type(document.get("moved")) is bool
    )


def _message(document: Document) -> bool:
    return _texts("conversation_token")(document) and _identifier(
        document.get("messageId")
    )


def _attachment(document: Document) -> bool:
    # ``captionSent: null`` means there was no caption.
    return (
        _identifier(document.get("attachmentId"))
        and "captionSent" in document
        and (document["captionSent"] is True or document["captionSent"] is None)
    )


def _batch_sent(document: Document) -> bool:
    sent = document.get("sent")
    return (
        _texts("conversation_token")(document)
        and document.get("failed") == []
        and isinstance(sent, list)
        and bool(sent)
        and all(
            isinstance(item, Mapping) and _identifier(item.get("messageId"))
            for item in sent
        )
    )


def _group(document: Document) -> bool:
    return (
        _texts("conversation_token")(document)
        and document.get("invitations_failed") == []
    )


def _deck_item(document: Document) -> bool:
    return _identifier(document.get("id"))


def _board(document: Document) -> bool:
    created = document.get("created")
    board = created.get("board") if isinstance(created, Mapping) else None
    return (
        document.get("complete") is True
        and isinstance(board, Mapping)
        and _identifier(board.get("id"))
    )


def _new_label(document: Document) -> bool:
    return document.get("confirmed") is True and isinstance(
        document.get("label"), Mapping
    )


def _updated_label(document: Document) -> bool:
    return (
        isinstance(document.get("label"), Mapping)
        and type(document.get("changed")) is bool
    )


def _row(document: Document) -> bool:
    target = document.get("target")
    return (
        isinstance(target, Mapping)
        and _identifier(target.get("rowId"))
        and isinstance(document.get("cells"), (list, Mapping))
    )


def _status_snapshot(document: Document) -> bool:
    return (
        document.get("snapshot") == "configured"
        and type(document.get("configured")) is bool
    )


def _status_type(document: Document) -> bool:
    return _status_snapshot(document) and (
        not document["configured"] or _texts("status")(document)
    )


def _each(rule: Rule, names: str) -> dict[str, Rule]:
    return {name: rule for name in names.split()}


#: The evidence that proves each write finished, from the upstream 1.4.0 handlers.
#: A new tool stays ``uncertain`` until its receipt is registered here.
_DONE_RULES: Mapping[str, Rule] = {
    "availability_set_absence": _true("saved", "configured"),
    **_each(_texts("uid", "etag"), "calendar_create_event calendar_update_event"),
    **_each(
        _texts("uid", "etag", "from", "to"),
        "calendar_move_event calendar_transfer_event",
    ),
    **_each(
        _true("deleted"),
        "calendar_delete_event contacts_delete_contact notes_delete "
        "tasks_delete_task deck_delete_board deck_delete_stack deck_delete_label",
    ),
    **{name: _contact(status) for name, status in _NUMERIC_STATUSES.items()},
    "deck_create_board": _board,
    "deck_create_label": _new_label,
    "deck_update_label": _updated_label,
    **_each(
        _deck_item,
        "deck_create_card deck_edit_card deck_move_card deck_delete_card "
        "deck_create_stack",
    ),
    **_each(
        _true("confirmed"),
        "deck_set_card_done deck_set_card_archived deck_edit_card_labels "
        "deck_link_card_file deck_unlink_card_file deck_add_card_dependency "
        "deck_remove_card_dependency",
    ),
    "files_add_comment": _commented,
    "files_copy": _relocated,
    "files_create": _file_written("saved", _created_file),
    "files_delete": _status(
        "removed_observed_in_trash", "removed_destination_unconfirmed"
    ),
    "files_edit": _file_written("replaced", _edited_file),
    "files_mkdir": _folder,
    "files_move": _relocated,
    "files_move_batch": _moved_batch,
    "files_replace": _file_written("replaced", _edited_file),
    "files_set_tag": _tagged,
    "files_share": _shared,
    "files_undo_batch": _undone_batch,
    "files_unshare": _texts("removed"),
    "files_version_restore": _texts("path", "etag", "version"),
    "forms_create_form": _status("complete"),
    **_each(
        _applied_or_unchanged,
        "forms_add_option forms_add_question forms_change_question_type "
        "forms_delete_option forms_delete_question forms_reorder_options "
        "forms_reorder_questions forms_update_option forms_update_question "
        "collectives_add_member collectives_create collectives_create_collective "
        "collectives_edit collectives_move collectives_remove_member "
        "collectives_set_member_level",
    ),
    "mail_create_draft": _draft,
    "mail_move_message": _mail_moved,
    "mail_save_attachment": _outcome("saved", "replaced", verified=True),
    # ``sentNotCopied`` was sent; sending again would duplicate the message.
    "mail_send_message": _outcome("sent", "sentNotCopied"),
    "mail_set_flags": _flags,
    **_each(_note, "notes_create notes_edit notes_move"),
    "notifications_dismiss": _outcome("dismissed", "absent"),
    **_each(
        _status("completed"), "routines_create_mail_card routines_create_meeting"
    ),
    "status_set_message": _status_snapshot,
    "status_set_type": _status_type,
    **_each(
        _status("observed"),
        "tables_create_column tables_create_table tables_create_view "
        "tables_share_node tables_unshare_node tables_update_column "
        "tables_update_table tables_update_view",
    ),
    **_each(_row, "tables_create_row tables_update_row"),
    "talk_attach_file": _attachment,
    "talk_create_group": _group,
    **_each(_message, "talk_message_user talk_quote_file talk_reply"),
    "talk_send_batch": _batch_sent,
    **_each(
        _texts("uid", "etag"),
        "tasks_complete_task tasks_create_task tasks_edit_task",
    ),
}


def _text_receipts(outcome: ToolCallOutcome) -> list[Any]:
    """Every text block that is JSON; prose blocks are left out."""
    receipts = []
    for block in outcome.content:
        try:
            receipts.append(json.loads(block["text"]))
        except (KeyError, TypeError, ValueError):
            continue
    return receipts


def receipt_contradicts(outcome: ToolCallOutcome) -> bool:
    """Whether the JSON texts and the structured content tell different stories."""
    receipts = _text_receipts(outcome)
    if outcome.structured_content is not None:
        receipts.append(outcome.structured_content)
    # Compared as JSON, so that ``true``, ``1`` and ``1.0`` stay distinct.
    return len({json.dumps(item, sort_keys=True) for item in receipts}) > 1


def _document(outcome: ToolCallOutcome) -> Document | None:
    """The one receipt of an answer; ``None`` if absent or contradictory."""
    if receipt_contradicts(outcome):
        return None
    receipts = _text_receipts(outcome)
    document = receipts[0] if receipts else outcome.structured_content
    return document if isinstance(document, Mapping) else None


def judge_write_receipt(tool_name: str, outcome: ToolCallOutcome) -> Verdict:
    """Judge the upstream answer to one confirmed write."""
    if outcome.is_error:
        # Even a refusal proves nothing next to traces of a write.
        if _shows_a_write(tool_name, outcome):
            return "uncertain"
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
    if document is None:
        return "uncertain"
    if tool_name in POLL_DONE_STATUS:
        if reports_shortfall(tool_name, document):
            return "uncertain"
        return judge_poll_receipt(tool_name, document)
    # For example a shared target that still needs ``confirm_shared``.
    if document.get("requiresConfirmation") is True:
        return "refused" if is_untouched_plan(tool_name, outcome) else "uncertain"
    if _has_malformed_verdict_field(tool_name, document):
        return "uncertain"
    status, result = document.get("status"), document.get("outcome")
    if status in _REFUSED_STATUSES or result in _REFUSED_OUTCOMES:
        # Both fields, when present, must say that nothing was written.
        mixed = (status is not None and status not in _REFUSED_STATUSES) or (
            result is not None and result not in _REFUSED_OUTCOMES
        )
        if mixed or _shows_a_write(tool_name, outcome):
            return "uncertain"
        return "refused"
    rule = _DONE_RULES.get(tool_name)
    if rule is None or reports_shortfall(tool_name, document):
        return "uncertain"
    return "done" if rule(document) else "uncertain"


def _has_malformed_verdict_field(tool_name: str, document: Document) -> bool:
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


def _documents(outcome: ToolCallOutcome) -> list[Document]:
    """Every JSON object the answer carries, as text or structured content."""
    receipts = [*_text_receipts(outcome), outcome.structured_content]
    return [item for item in receipts if isinstance(item, Mapping)]


def _carries_link(tool_name: str, outcome: ToolCallOutcome) -> bool:
    """Whether the answer holds a link field, or for a link tool any link token."""
    if any(_LINK_KEYS & set(document) for document in _documents(outcome)):
        return True
    if tool_name not in _LINK_TOOLS:
        return False
    # ``curl``, ``message`` or plain prose may embed the link.
    texts = [str(block.get("text", "")) for block in outcome.content]
    texts.append(json.dumps(outcome.structured_content, default=str))
    return any(_LINK_TOKEN.search(text) for text in texts)


def _claims_a_write(
    document: Document, *, planned_change: bool = False
) -> bool:
    """Whether an object says that something was, or may have been, written."""
    flags = (
        "added",
        "created",
        "deleted",
        "linked",
        "moved",
        "saved",
        "sent",
        "unlinked",
        "verified",
    )
    if any(document.get(key) is True for key in flags):
        return True
    if document.get("changed") is True and not planned_change:
        return True
    if document.get("partial") not in (None, False):
        return True
    if any(
        isinstance(value, str) and value in _UNPROVEN_VALUES
        for value in (document.get("status"), document.get("outcome"))
    ):
        return True
    if any(document.get(key) for key in ("applied", "created_paths")):
        return True
    # Receipt shapes: moved batches, undone moves and a removed share.
    moved, undone = document.get("moved"), document.get("undone")
    return (
        (isinstance(moved, list) and bool(moved))
        or (type(undone) is int and undone > 0)
        or isinstance(document.get("removed"), str)
    )


def _shows_a_write(tool_name: str, outcome: ToolCallOutcome) -> bool:
    return _carries_link(tool_name, outcome) or any(
        _claims_a_write(document) for document in _documents(outcome)
    )


def is_untouched_plan(tool_name: str, outcome: ToolCallOutcome) -> bool:
    """Whether nothing in a confirmation request hints at a write or a result.

    Only such an answer proves that nothing was written.  Keys that upstream
    1.4.0 plans legitimately carry are allowed for their own tool alone.
    """
    if receipt_contradicts(outcome) or _carries_link(tool_name, outcome):
        return False
    return not any(
        _claims_a_write(
            document, planned_change=tool_name in _PLANS_WITH_CHANGED
        )
        or _has_receipt_field(tool_name, document)
        for document in _documents(outcome)
    )


def _has_receipt_field(tool_name: str, document: Document) -> bool:
    """Whether an object has a field that belongs to a result, not to a plan."""
    if "status" in document:
        return True
    if "outcome" in document and not (
        tool_name == "collectives_add_member"
        and document["outcome"] in _PLANNED_MEMBERSHIPS
    ):
        return True
    if any(
        key in document
        for key in ("alarmReceipt", "captionSent", "confirmed", "idAfter")
    ):
        return True
    if document.get("nativeCallAttempted") not in (None, False):
        return True
    if any(
        document.get(key) is False
        for key in ("added", "complete", "deleted", "saved", "success", "verified")
    ):
        return True
    # A batch move plan lists the conflicts it foresees.
    if tool_name != "files_move_batch" and document.get("conflicts"):
        return True
    return any(
        document.get(key)
        for key in (
            "error",
            "errors",
            "failed",
            "invitations_failed",
            "not_attempted",
            "not_copied",
            "not_done",
            "pending",
            "remaining",
        )
    )


def reports_shortfall(tool_name: str, document: Document) -> bool:
    """Whether a receipt admits a gap, whatever else it claims."""
    if any(
        isinstance(value, str) and value in _UNPROVEN_VALUES
        for value in (document.get("status"), document.get("outcome"))
    ):
        return True
    if document.get("confirmed") in (False, "probable"):
        return True
    if "partial" in document and document["partial"] is not False:
        return True
    if document.get("requiresConfirmation") not in (None, False):
        return True
    if any(
        document.get(key) is False
        for key in (
            "added",
            "captionSent",
            "complete",
            "deleted",
            "ok",
            "saved",
            "success",
            "verified",
        )
    ):
        return True
    if any(
        document.get(key)
        for key in (
            "conflicts",
            "error",
            "errors",
            "failed",
            "invitations_failed",
            "not_attempted",
            "not_copied",
            "not_done",
            "remaining",
        )
    ):
        return True
    if "idAfter" in document and document["idAfter"] is None:
        return True
    pending = document.get("pending")
    if pending and not (isinstance(pending, Mapping) and not any(pending.values())):
        return True
    # Deck reports a missed assignee or label only as a warning.
    if tool_name.startswith("deck_") and document.get("warnings"):
        return True
    if "alarmReceipt" not in document:
        return False
    alarm = document["alarmReceipt"]
    return not isinstance(alarm, Mapping) or alarm.get("status") != "applied"
