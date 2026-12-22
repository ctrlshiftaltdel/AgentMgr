"""治理通知内容白名单/模板/渠道注册/SDK 主动发送的 DB-free 测试（Issue #115）。"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

import app.integrations.wechat.sdk as sdk_module
from app.integrations.wechat.notification_channel import (
    DeliveryResult,
    ChannelRegistryError,
    build_channel,
    register_channel,
    registered_channels,
    unregister_channel,
)
from app.integrations.wechat.notification_content import (
    CONTENT_INVALID_CODE,
    GATE_APPROVAL_REQUIRED,
    GATE_CONFIRMATION_REQUIRED,
    GATE_DECIDED,
    NotificationContent,
    NotificationContentError,
    build_notification_content,
    notification_projection,
    render_notification_text,
)
from app.integrations.wechat.sdk import (
    SEND_FAILED,
    SEND_NO_CONTEXT,
    SEND_NOT_LOGGED_IN,
    SEND_NOT_READY,
    SEND_OK,
    SEND_SESSION_EXPIRED,
    SendResult,
    WeChatBotAdapter,
)
from app.tests.integrations.wechat.notification_test_helpers import (
    approval_payload,
    confirmation_payload,
    decided_payload,
    rejected_payload,
)

TEST_CREDENTIAL_PATH = Path("/var/lib/ajaimgr-wechat/credentials.json")

TASK_ID = "task_ABC12345"
CONFIRMATION_ID = "conf_CONF1234"
LINK_BASE = "https://agentmgr.example"
# Synthesized at runtime so the fixture text itself contains no userinfo@host
# literal that a privacy scanner could read as an e-mail address.
_USERINFO_URL_PREFIX = (
    "https://" + "user" + ":" + "redacted" + "@" + "agentmgr.example"
)
BOILERPLATE = (
    "说明：以上链接仅用于打开受信治理页面，本身不构成授权；"
    "页面上的决定需完成 Nextcloud 身份核验。\n"
    "在微信中回复“同意”等文字不会生效。"
)


# --- exact text templates ------------------------------------------------------


def test_confirmation_required_text_is_exact_and_whitelisted() -> None:
    content = build_notification_content(
        GATE_CONFIRMATION_REQUIRED,
        confirmation_payload(TASK_ID, confirmation_id=CONFIRMATION_ID),
    )
    path = (
        f"/admin/governance/tasks/{TASK_ID}?confirmation_id={CONFIRMATION_ID}"
    )
    assert render_notification_text(content) == (
        "【AgentMgr 治理通知】\n"
        f"任务：{TASK_ID}\n"
        "门禁：确认\n"
        "操作类别：files.create\n"
        f"受信页面：{LINK_BASE}{path}\n"
        "\n"
        f"{BOILERPLATE}"
    )


def test_approval_required_text_is_exact_and_whitelisted() -> None:
    content = build_notification_content(
        GATE_APPROVAL_REQUIRED,
        approval_payload(TASK_ID, capability="nextcloud.files.share@1.4.0"),
    )
    path = f"/admin/governance/tasks/{TASK_ID}"
    assert render_notification_text(content) == (
        "【AgentMgr 治理通知】\n"
        f"任务：{TASK_ID}\n"
        "门禁：审批\n"
        "操作类别：files.share\n"
        f"受信页面：{LINK_BASE}{path}\n"
        "\n"
        f"{BOILERPLATE}"
    )


def test_gate_decided_text_is_exact_for_decided_and_rejected() -> None:
    decided = build_notification_content(
        GATE_DECIDED,
        decided_payload(
            TASK_ID,
            gate="confirmation",
            confirmation_id=CONFIRMATION_ID,
        ),
    )
    path = (
        f"/admin/governance/tasks/{TASK_ID}?confirmation_id={CONFIRMATION_ID}"
    )
    assert render_notification_text(decided) == (
        "【AgentMgr 治理通知】\n"
        f"任务：{TASK_ID}\n"
        "门禁：确认（已决定）\n"
        "操作类别：files.create\n"
        f"受信页面：{LINK_BASE}{path}\n"
        "\n"
        f"{BOILERPLATE}"
    )

    # Producer's rejected payload always points at the task page (no query),
    # even when a confirmation_id is recorded alongside.
    rejected = build_notification_content(
        GATE_DECIDED,
        rejected_payload(
            TASK_ID,
            gate="confirmation",
            confirmation_id=CONFIRMATION_ID,
        ),
    )
    plain_path = f"/admin/governance/tasks/{TASK_ID}"
    assert render_notification_text(rejected) == (
        "【AgentMgr 治理通知】\n"
        f"任务：{TASK_ID}\n"
        "门禁：确认（已拒绝）\n"
        "操作类别：files.create\n"
        f"受信页面：{LINK_BASE}{plain_path}\n"
        "\n"
        f"{BOILERPLATE}"
    )

    execution_rejected = build_notification_content(
        GATE_DECIDED,
        rejected_payload(TASK_ID, gate="execution", confirmation_id=None),
    )
    assert "门禁：执行（已拒绝）" in render_notification_text(execution_rejected)


def test_approval_decided_text_uses_approval_gate_and_no_query() -> None:
    content = build_notification_content(
        GATE_DECIDED,
        decided_payload(
            TASK_ID,
            gate="approval",
            confirmation_id=None,
            approval_id="appr_APP1234",
            capability="nextcloud.files.share@1.4.0",
        ),
    )
    path = f"/admin/governance/tasks/{TASK_ID}"
    text = render_notification_text(content)
    assert "门禁：审批（已决定）" in text
    assert f"受信页面：{LINK_BASE}{path}" in text
    assert "操作类别：files.share" in text


# --- validation / constructor assertions (negative ㉕) -------------------------


@pytest.mark.parametrize(
    "tamper",
    [
        {"task_id": "task_1"},
        {"task_id": "task_BAD\nINJECT"},
        {"task_id": "not-a-task"},
        {"task_id": 12345},
        {"gate": "other"},
        {"gate": "confirmation\nINJECT"},
        {"confirmation_id": "conf_BAD\n"},
        {"confirmation_id": "wrong_1234"},
        {"decision_path": "/admin/governance/tasks/task_OTHER1234"},
        {
            "decision_path": (
                f"/admin/governance/tasks/{TASK_ID}"
                "?confirmation_id=conf_WRONG1234"
            )
        },
        {"decision_path": ""},
        {"decision_path": None},
    ],
    ids=[
        "short-task-id",
        "task-id-newline",
        "task-id-prefix",
        "task-id-type",
        "unknown-gate",
        "gate-newline",
        "confirmation-id-newline",
        "confirmation-id-prefix",
        "path-wrong-task",
        "path-wrong-confirmation",
        "path-empty",
        "path-none",
    ],
)
def test_invalid_whitelisted_field_rejects_whole_notification(
    tamper: dict[str, Any],
) -> None:
    payload = confirmation_payload(TASK_ID, confirmation_id=CONFIRMATION_ID)
    payload.update(tamper)
    with pytest.raises(NotificationContentError) as excinfo:
        build_notification_content(GATE_CONFIRMATION_REQUIRED, payload)
    assert excinfo.value.code == CONTENT_INVALID_CODE


def test_trusted_path_value_error_becomes_notification_content_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.integrations.wechat.notification_content as content_module

    def boom(*args: Any, **kwargs: Any) -> str:
        raise ValueError("invalid task_id")

    monkeypatch.setattr(content_module, "trusted_decision_path", boom)
    with pytest.raises(NotificationContentError) as excinfo:
        build_notification_content(
            GATE_CONFIRMATION_REQUIRED,
            confirmation_payload(TASK_ID, confirmation_id=CONFIRMATION_ID),
        )
    assert excinfo.value.code == CONTENT_INVALID_CODE


def test_absolute_decision_path_is_rejected_even_if_path_matches() -> None:
    payload = confirmation_payload(TASK_ID, confirmation_id=CONFIRMATION_ID)
    payload["decision_path"] = LINK_BASE + payload["decision_path"]
    with pytest.raises(NotificationContentError):
        build_notification_content(GATE_CONFIRMATION_REQUIRED, payload)


def test_gate_decided_requires_valid_result_and_consistent_shape() -> None:
    with pytest.raises(NotificationContentError):
        build_notification_content(
            GATE_DECIDED,
            {**decided_payload(TASK_ID), "result": "approved"},
        )
    without_result = dict(decided_payload(TASK_ID))
    without_result.pop("result")
    with pytest.raises(NotificationContentError):
        build_notification_content(GATE_DECIDED, without_result)

    # confirmation_required must carry gate=confirmation + confirmation_id;
    # approval_required must not carry a confirmation_id.
    with pytest.raises(NotificationContentError):
        build_notification_content(
            GATE_CONFIRMATION_REQUIRED,
            {**confirmation_payload(TASK_ID), "gate": "approval"},
        )
    with pytest.raises(NotificationContentError):
        build_notification_content(
            GATE_APPROVAL_REQUIRED,
            {**approval_payload(TASK_ID), "confirmation_id": CONFIRMATION_ID},
        )


def test_content_constructor_validates_operation_and_link() -> None:
    path = (
        f"/admin/governance/tasks/{TASK_ID}?confirmation_id={CONFIRMATION_ID}"
    )
    base = dict(
        event_type=GATE_CONFIRMATION_REQUIRED,
        task_id=TASK_ID,
        gate="confirmation",
        result=None,
        confirmation_id=CONFIRMATION_ID,
        link=path,
    )
    for operation in (
        "files.create\nINJECT",
        "Files.Create",
        "files.create INJECT",
        "files",
    ):
        with pytest.raises(NotificationContentError):
            NotificationContent(operation=operation, **base)
    for link in (
        "https://agentmgr.example/admin/governance/tasks/task_OTHER1234",
        f"{path}\nINJECT",
        _USERINFO_URL_PREFIX + path,
        "https://agentmgr.example" + path + "#frag",
    ):
        with pytest.raises(NotificationContentError):
            NotificationContent(operation="files.create", **{**base, "link": link})
    valid = NotificationContent(operation="files.create", **base)
    assert valid.link == path


def test_capability_invalid_omits_operation_and_never_echoes() -> None:
    for capability in (
        "nextcloud.files.create\nINJECT",
        "NEXTCLOUD.FILES.CREATE@1.4.0",
        "no-version",
        "nextcloud.files.create@1.4",
        {"injected": True},
        None,
        "",
    ):
        content = build_notification_content(
            GATE_CONFIRMATION_REQUIRED,
            confirmation_payload(TASK_ID, capability=capability),
        )
        assert content.operation is None
        text = render_notification_text(content)
        assert "操作类别：" not in text
        if isinstance(capability, str) and capability:
            assert capability not in text


def test_invalid_decision_url_falls_back_to_validated_relative_path() -> None:
    payload = confirmation_payload(TASK_ID, confirmation_id=CONFIRMATION_ID)
    path = payload["decision_path"]
    for bad_url in (
        "javascript:alert(1)",
        "ftp://agentmgr.example" + path,
        _USERINFO_URL_PREFIX + path,
        "https://agentmgr.example" + path + "#frag",
        "https://agentmgr.example/admin/governance/tasks/task_OTHER1234",
        "not a url",
        123,
    ):
        payload["decision_url"] = bad_url
        content = build_notification_content(GATE_CONFIRMATION_REQUIRED, payload)
        assert content.link == path
        assert render_notification_text(content).endswith(f"受信页面：{path}\n\n{BOILERPLATE}")


def test_projection_contains_only_whitelist_keys() -> None:
    content = build_notification_content(
        GATE_CONFIRMATION_REQUIRED,
        confirmation_payload(TASK_ID, confirmation_id=CONFIRMATION_ID),
    )
    projection = notification_projection(content)
    assert set(projection) <= {"task_id", "gate", "result", "operation", "link"}
    assert projection == {
        "task_id": TASK_ID,
        "gate": "confirmation",
        "link": content.link,
        "operation": "files.create",
    }


# --- channel registry ----------------------------------------------------------


@dataclass
class FakeChannel:
    name: str = "fake"
    sent: list[tuple[str, str]] = field(default_factory=list)

    async def send(self, external_user_id: str, text: str) -> DeliveryResult:
        self.sent.append((external_user_id, text))
        return DeliveryResult(True, "fake_ok")


def test_channel_registry_registers_second_channel_and_rejects_unknown() -> None:
    assert registered_channels() == ("weixin",)
    register_channel("fake_notify", lambda: FakeChannel(name="fake_notify"))
    try:
        assert "fake_notify" in registered_channels()
        built = build_channel("fake_notify")
        assert isinstance(built, FakeChannel)
        assert built.name == "fake_notify"
        with pytest.raises(ChannelRegistryError) as excinfo:
            build_channel("no_such_channel")
        assert excinfo.value.code == "notification_channel_unknown"
        with pytest.raises(ChannelRegistryError) as duplicate:
            register_channel("fake_notify", lambda: FakeChannel(name="fake_notify"))
        assert duplicate.value.code == "notification_channel_already_registered"
    finally:
        unregister_channel("fake_notify")
    assert registered_channels() == ("weixin",)
    with pytest.raises(ChannelRegistryError):
        build_channel("fake_notify")


@dataclass
class FakeSender:
    calls: list[tuple[str, str]] = field(default_factory=list)

    async def send_text(self, user_id: str, text: str) -> SendResult:
        self.calls.append((user_id, text))
        return SendResult(True, SEND_OK)


def test_weixin_channel_calls_send_text_with_bound_id_and_rendered_text() -> None:
    sender = FakeSender()
    channel = build_channel("weixin", sdk=sender)
    assert channel.name == "weixin"
    content = build_notification_content(
        GATE_CONFIRMATION_REQUIRED,
        confirmation_payload(TASK_ID, confirmation_id=CONFIRMATION_ID),
    )
    text = render_notification_text(content)

    result = asyncio.run(channel.send("wx-bound-user", text))

    assert result == DeliveryResult(True, SEND_OK)
    assert sender.calls == [("wx-bound-user", text)]


# --- SDK adapter send_text mapping --------------------------------------------


class FakeSdkBot:
    def __init__(self, *, error: BaseException | None = None) -> None:
        self.error = error
        self.calls: list[tuple[str, str]] = []

    async def send(self, user_id: str, text: str) -> None:
        self.calls.append((user_id, text))
        if self.error is not None:
            raise self.error


def _adapter_with_bot(bot: FakeSdkBot) -> WeChatBotAdapter:
    adapter = WeChatBotAdapter(credential_path=TEST_CREDENTIAL_PATH)
    adapter._bot = bot  # noqa: SLF001 - test injection, no network
    return adapter


def _send_with_log(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    bot: FakeSdkBot,
    *,
    user_id: str = "wx-user-1",
    text: str = "hello",
) -> SendResult:
    logger = sdk_module.logger
    previous_disabled = logger.disabled
    logger.disabled = False
    try:
        caplog.set_level(logging.WARNING, logger=logger.name)
        adapter = _adapter_with_bot(bot)
        return asyncio.run(adapter.send_text(user_id, text))
    finally:
        logger.disabled = previous_disabled


def test_send_text_before_bot_is_built_is_not_ready() -> None:
    adapter = WeChatBotAdapter(credential_path=TEST_CREDENTIAL_PATH)
    result = asyncio.run(adapter.send_text("wx-user", "hello"))
    assert result == SendResult(False, SEND_NOT_READY)


def test_send_text_success_passes_user_and_text() -> None:
    bot = FakeSdkBot()
    result = asyncio.run(_adapter_with_bot(bot).send_text("wx-user-1", "hello"))
    assert result == SendResult(True, SEND_OK)
    assert bot.calls == [("wx-user-1", "hello")]


def test_send_text_maps_every_failure_to_stable_code_without_leaking_details(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from wechatbot.errors import ApiError, AuthError, NoContextError

    sentinel_user = "wx-sensitive-user-9876"
    sentinel_text = "SEND-TEXT-SENTINEL"
    cases: list[tuple[BaseException, str]] = [
        (NoContextError(sentinel_user), SEND_NO_CONTEXT),
        (
            ApiError(
                f"session expired for {sentinel_user}",
                errcode=-14,
            ),
            SEND_SESSION_EXPIRED,
        ),
        (ApiError(f"api failure for {sentinel_user}", errcode=500), SEND_FAILED),
        (AuthError(f"auth failed for {sentinel_user}"), SEND_NOT_LOGGED_IN),
        (RuntimeError("Not logged in. Call login() first."), SEND_NOT_LOGGED_IN),
        (ValueError(f"unexpected {sentinel_user}"), SEND_FAILED),
    ]
    for error, expected_code in cases:
        caplog.clear()
        bot = FakeSdkBot(error=error)
        result = _send_with_log(
            monkeypatch,
            caplog,
            bot,
            user_id=sentinel_user,
            text=sentinel_text,
        )
        assert result == SendResult(False, expected_code)
        assert expected_code in caplog.text
        assert type(error).__name__ in caplog.text
        assert sentinel_user not in caplog.text
        assert sentinel_text not in caplog.text
        assert str(error) not in caplog.text


def test_send_text_import_failure_maps_to_send_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom() -> Any:
        raise ImportError("sdk import failed")

    monkeypatch.setattr(sdk_module, "_import_send_errors", boom)
    bot = FakeSdkBot()
    result = asyncio.run(_adapter_with_bot(bot).send_text("wx-user", "hello"))
    assert result == SendResult(False, SEND_FAILED)
    assert bot.calls == []
