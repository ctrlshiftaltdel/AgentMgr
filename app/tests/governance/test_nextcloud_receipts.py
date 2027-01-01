"""Receipt verdicts of confirmed Nextcloud writes outside polls (#233).

Pure tests with synthetic data only: no database and no network.  The shapes
follow upstream 1.4.0.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.integrations.nextcloud import ToolCallOutcome
from app.tasks.connectors import nextcloud as connector
from app.tasks.connectors.nextcloud_receipts import judge_write_receipt


def _answer(document: object, **options: object) -> ToolCallOutcome:
    options.setdefault("is_error", False)
    return ToolCallOutcome(
        content=({"type": "text", "text": json.dumps(document)},), **options
    )


@pytest.mark.parametrize(
    ("answer", "verdict"),
    [
        ({"outcome": "sent", "sent": True}, "done"),
        # Sent but not copied to Sent: resending would duplicate it.
        ({"outcome": "sentNotCopied", "sent": True}, "done"),
        ({"outcome": "refused", "sent": False}, "refused"),
        ({"outcome": "notSent", "sent": False}, "refused"),
        ({"outcome": "uncertain", "sent": None}, "uncertain"),
        ({"outcome": "queued"}, "uncertain"),
        ({}, "uncertain"),
        ([], "uncertain"),
    ],
)
def test_mail_send_message(answer: object, verdict: str) -> None:
    assert judge_write_receipt("mail_send_message", _answer(answer)) == verdict


@pytest.mark.parametrize(
    ("tool_name", "document"),
    [
        ("files_create", {"outcome": "saved", "verified": True}),
        ("files_edit", {"outcome": "replaced", "verified": True}),
        ("files_delete", {"status": "removed_destination_unconfirmed"}),
        ("files_mkdir", {"path": "/synthetic", "created": False}),
        (
            "files_move_batch",
            {"batch_id": 1, "moved": [{"from": "/a", "to": "/b", "toId": 2}]},
        ),
        ("forms_create_form", {"status": "complete"}),
        ("forms_add_option", {"status": "applied"}),
        ("forms_add_option", {"status": "not_attempted", "nativeCallAttempted": False}),
        ("collectives_edit", {"status": "applied"}),
        ("tables_create_column", {"status": "observed"}),
        ("routines_create_meeting", {"status": "completed"}),
        ("notifications_dismiss", {"outcome": "dismissed", "partial": False}),
        ("deck_set_card_done", {"confirmed": True, "changed": True}),
        (
            "talk_send_batch",
            {
                "conversation_token": "synthetic",
                "sent": [{"index": 0, "messageId": 1}],
                "failed": [],
            },
        ),
        (
            "mail_create_draft",
            {"created": True, "draftsMailboxId": 1, "uid": 2, "sent": False},
        ),
        (
            "mail_move_message",
            {"messageId": 1, "moved": False, "notes": ["synthetic"]},
        ),
    ],
)
def test_finished_receipts(tool_name: str, document: dict) -> None:
    assert judge_write_receipt(tool_name, _answer(document)) == "done"


@pytest.mark.parametrize(
    ("tool_name", "document"),
    [
        ("availability_set_absence", {"saved": False, "error": "synthetic"}),
        ("calendar_create_event", {"alarmReceipt": {"status": "partial"}}),
        ("files_create", {"outcome": "saved", "verified": False}),
        ("files_replace", {"outcome": "uncertain", "verified": False}),
        ("mail_save_attachment", {"message": "synthetic"}),
        ("files_add_comment", {"added": False, "error": "synthetic"}),
        ("files_copy", {"partial": True, "not_copied": ["/synthetic"]}),
        ("files_move_batch", {"moved": [], "failed": {"from": "/a"}}),
        ("files_undo_batch", {"conflicts": [{"from": "/a"}]}),
        ("forms_create_form", {"status": "unconfirmed"}),
        ("forms_delete_option", {"status": "partial"}),
        ("collectives_add_member", {"status": "uncertain"}),
        ("tables_update_table", {"status": "different"}),
        ("tables_share_node", {"status": "unverified"}),
        ("routines_create_mail_card", {"status": "stopped"}),
        ("notifications_dismiss", {"outcome": "uncertain", "partial": True}),
        ("deck_create_card", {"confirmed": "probable"}),
        ("deck_create_card", {"id": 1, "warnings": ["synthetic"]}),
        ("deck_edit_card_labels", {"confirmed": False, "partial": True}),
        ("deck_create_board", {"complete": False}),
        ("talk_send_batch", {"sent": [], "failed": [{"index": 0}]}),
        ("talk_attach_file", {"attachmentId": 1, "captionSent": False}),
        ("talk_create_group", {"invitations_failed": [{"id": "synthetic"}]}),
    ],
)
def test_shortfalls_are_uncertain(tool_name: str, document: dict) -> None:
    assert judge_write_receipt(tool_name, _answer(document)) == "uncertain"


@pytest.mark.parametrize(
    ("tool_name", "document"),
    [
        ("contacts_create_contact", {"requiresConfirmation": True}),
        ("deck_edit_card", {"requiresConfirmation": True, "scope": "shared"}),
        ("forms_create_form", {"status": "refused"}),
        ("collectives_create_collective", {"status": "not_applied"}),
        ("routines_create_meeting", {"status": "refused"}),
    ],
)
def test_refusals_without_the_error_flag(tool_name: str, document: dict) -> None:
    assert judge_write_receipt(tool_name, _answer(document)) == "refused"


@pytest.mark.parametrize("field", ["status", "outcome"])
@pytest.mark.parametrize(
    "value",
    [{}, {"value": "applied"}, [], ["applied"], None, True, 1, 201, 1.5],
)
@pytest.mark.parametrize(
    "tool_name",
    [
        "mail_send_message",  # fixed outcome
        "files_create",  # fixed outcome that also needs ``verified``
        "files_delete",  # fixed status
        "forms_add_option",  # prefix rule
        "talk_reply",  # no fixed success value
        "polls_add_option",  # poll judge
    ],
)
def test_non_string_verdict_fields_never_succeed(
    tool_name: str, value: object, field: str
) -> None:
    document = {field: value, "verified": True}
    assert judge_write_receipt(tool_name, _answer(document)) == "uncertain"


@pytest.mark.parametrize(
    ("tool_name", "status", "verdict"),
    [
        ("contacts_create_contact", 201, "done"),
        ("contacts_edit_contact", 204, "done"),
        ("contacts_create_contact", 204, "uncertain"),
        ("contacts_edit_contact", 201, "uncertain"),
        ("contacts_create_contact", 201.0, "uncertain"),
        ("contacts_create_contact", {"code": 201}, "uncertain"),
        ("contacts_edit_contact", [204], "uncertain"),
    ],
)
def test_contact_writes_answer_with_a_numeric_status(
    tool_name: str, status: object, verdict: str
) -> None:
    answer = _answer(
        {"uid": "synthetic", "uri": "synthetic.vcf", "status": status}
    )
    assert judge_write_receipt(tool_name, answer) == verdict


@pytest.mark.parametrize("status", [{}, ["applied"], None, 1])
def test_non_string_alarm_status_is_uncertain(status: object) -> None:
    answer = _answer({"alarmReceipt": {"status": status}})
    assert judge_write_receipt("calendar_create_event", answer) == "uncertain"


def test_error_flag_does_not_prove_that_nothing_was_written() -> None:
    failed = ToolCallOutcome(is_error=True, error_kind="tool_error")
    assert judge_write_receipt("mail_send_message", failed) == "uncertain"


@pytest.mark.parametrize(
    ("code", "verdict"), [(-32602, "refused"), (-32603, "uncertain")]
)
def test_jsonrpc_errors(code: int, verdict: str) -> None:
    failed = ToolCallOutcome(
        is_error=True, error_kind="jsonrpc_error", jsonrpc_code=code
    )
    assert judge_write_receipt("talk_reply", failed) == verdict


@pytest.mark.parametrize(
    ("tool_name", "capability", "judged"),
    [
        ("mail_send_message", "nextcloud.mail.send@1.4.0", True),
        ("mail_send_message", "nextcloud.mail.send.preview@1.4.0", False),
        ("files_list", "nextcloud.files.read@1.4.0", False),
        ("files_upload", "nextcloud.files.create@1.4.0", True),
        ("files_checkout", "nextcloud.files.edit@1.4.0", True),
        ("files_upload", "nextcloud.files.create.preview@1.4.0", False),
    ],
)
def test_only_confirmed_writes_are_judged(
    tool_name: str, capability: str, judged: bool
) -> None:
    prepared = SimpleNamespace(tool_name=tool_name, capability=capability)
    verdict = connector._write_verdict(prepared, _answer({"outcome": "uncertain"}))
    assert (verdict is not None) is judged
