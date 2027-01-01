"""Send targets on the trusted decision pages (#233 M1). Synthetic values only."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.governance import nextcloud_targets as targets_module
from app.governance.nextcloud_targets import (
    MAX_DECISION_TARGETS,
    MAX_TARGET_LENGTH,
    decision_targets,
)
from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool
from app.security.approval.summary import build_operation_summary
from app.tasks.connectors.nextcloud import (
    B2ConnectorConfig,
    ConnectorRejected,
    build_write_call_plan,
)

APP_DIR = Path(__file__).resolve().parents[2]
TEMPLATES = ("governance_decision.html", "hub_decision_page.html")


def _capability(tool: str) -> str:
    return per_tool_spec_for_tool(tool).capability


def _task(
    tool: str,
    arguments: dict[str, Any],
    *,
    capability: str | None = None,
    hub: bool = False,
) -> Any:
    return SimpleNamespace(
        requested_capabilities=[capability or _capability(tool)],
        payload={"tool_name": tool, "arguments": arguments},
        sla={"decision_auth_source": "hub"} if hub else {},
        result={},
    )


def _render(template: str, summary: Any) -> str:
    environment = Environment(
        loader=FileSystemLoader(APP_DIR / "api" / "templates"),
        autoescape=select_autoescape(["html"]),
    )
    return environment.get_template(template).render(summary=summary)


def _addresses(prefix: str, count: int) -> list[str]:
    return [f"{prefix}{index}@example.com" for index in range(count)]


def test_listed_arguments_exist_in_the_pinned_upstream_schema() -> None:
    fixture = APP_DIR / "tests" / "fixtures" / "nextcloud" / "upstream_1_4_0_tools.json"
    tools = {
        tool["name"]: tool["inputSchema"]["properties"]
        for tool in json.loads(fixture.read_text(encoding="utf-8"))["tools"]
    }
    for tool, names in targets_module._TARGET_ARGUMENTS.items():
        assert set(names) <= set(tools[tool]), tool
    for tool, members in targets_module._OBJECT_MEMBERS.items():
        assert set(members) == set(tools[tool]["recipient"]["properties"]), tool


@pytest.mark.parametrize("hub", [False, True])
@pytest.mark.parametrize("template", TEMPLATES)
def test_every_mail_recipient_is_rendered(template: str, hub: bool) -> None:
    arguments = {name: _addresses(name, 50) for name in ("to", "cc", "bcc")}
    summary = build_operation_summary(_task("mail_send_message", arguments, hub=hub))
    assert not summary.targets_unpresentable
    assert dict(summary.targets) == {k: tuple(v) for k, v in arguments.items()}
    page = _render(template, summary)
    for values in arguments.values():
        for value in values:
            assert f">{value}</li>" in page
    # The object repr can travel into logs, so it carries no values.
    assert "example.com" not in repr(summary)


@pytest.mark.parametrize("template", TEMPLATES)
def test_conversation_target_is_shown_for_shared_and_per_tool_ids(
    template: str,
) -> None:
    for capability in (None, "nextcloud.talk.reply@1.4.0"):
        summary = build_operation_summary(
            _task(
                "talk_reply",
                {
                    "conversation_token": "synthetic-room",
                    "message": "hello",
                    "token": "synthetic-secret",
                },
                capability=capability,
            )
        )
        page = _render(template, summary)
        assert ">synthetic-room</li>" in page
        assert "synthetic-secret" not in page


@pytest.mark.parametrize(
    ("tool", "arguments", "expected"),
    [
        (
            "talk_create_group",
            {"participants": ["u1", "u2", "u3", "u4"]},
            {"participants": ("u1", "u2", "u3", "u4")},
        ),
        (
            "files_share",
            {"with": "user:" + "a" * 200},
            {"with": ("user:" + "a" * 200,)},
        ),
        (
            "polls_add_share",
            {"recipient": {"email_address": "a@example.com"}},
            {"recipient.email_address": ("a@example.com",)},
        ),
        (
            "tables_share_node",
            {"recipient": {"type": "group", "id": "synthetic-group"}},
            {
                "recipient.type": ("group",),
                "recipient.id": ("synthetic-group",),
            },
        ),
    ],
)
def test_other_targets_are_complete(
    tool: str, arguments: dict[str, Any], expected: dict[str, tuple[str, ...]]
) -> None:
    summary = build_operation_summary(_task(tool, arguments))
    assert not summary.targets_unpresentable
    assert dict(summary.targets) == expected


def test_link_grant_capability_is_verified_for_files_share() -> None:
    result = decision_targets(
        capability="nextcloud.files.link@1.4.0",
        tool_name="files_share",
        arguments={"with": "link"},
    )
    assert result.verified and result.presentable


@pytest.mark.parametrize(
    "arguments",
    [
        {"to": _addresses("to", MAX_DECISION_TARGETS + 1)},
        {"to": ["a" * (MAX_TARGET_LENGTH + 1)]},
        {"to": ["a\u202eb@example.com"]},
        {"to": ["a\nb@example.com"]},
        {"to": [{"address": "a@example.com"}]},
    ],
)
def test_targets_that_cannot_be_shown_exactly_are_refused(
    arguments: dict[str, Any],
) -> None:
    summary = build_operation_summary(_task("mail_send_message", arguments))
    assert summary.targets_unpresentable
    assert summary.targets == ()
    with pytest.raises(ConnectorRejected) as refused:
        build_write_call_plan(
            capability=_capability("mail_send_message"),
            tool_name="mail_send_message",
            arguments=arguments,
            config=B2ConnectorConfig(),
        )
    assert refused.value.code == "invalid_arguments"
    assert "example.com" not in refused.value.message


def test_unverified_identity_never_reveals_the_conversation() -> None:
    summary = build_operation_summary(
        _task(
            "talk_reply",
            {"conversation_token": "synthetic-room"},
            capability="nextcloud.files.create@1.4.0",
        )
    )
    assert summary.targets == ()
    assert summary.targets_unpresentable
    assert "synthetic-room" not in str(summary.parameters)


def test_unlisted_tool_keeps_its_token_hidden() -> None:
    summary = build_operation_summary(
        _task(
            "files_delete",
            {"path": "/synthetic", "conversation_token": "synthetic-room"},
        )
    )
    assert summary.targets == ()
    assert not summary.targets_unpresentable
    assert dict(summary.parameters)["conversation_token"] == "（已隐藏）"
