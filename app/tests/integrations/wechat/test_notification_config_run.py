"""通知配置与 ``run.py`` 装配的 DB-free 测试（Issue #115）。"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

import app.integrations.wechat.run as run_module
from app.integrations.wechat.config import (
    COMPANY_ID_ENV,
    CREDENTIAL_PATH_ENV,
    NOTIFY_BATCH_SIZE_ENV,
    NOTIFY_POLL_SECONDS_ENV,
    WeChatBridgeConfig,
    WeChatConfigError,
    config_from_env,
)
from app.integrations.wechat.sdk import SEND_OK, SendResult


def _cred(tmp_path: Path) -> Path:
    credential = tmp_path / "credentials.json"
    credential.write_text("{}", encoding="utf-8")
    return credential


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {
        CREDENTIAL_PATH_ENV: str(_cred(tmp_path)),
        COMPANY_ID_ENV: "7",
    }
    env.update(extra)
    return env


# --- settings ------------------------------------------------------------------


def test_notify_settings_default_and_configurable(tmp_path: Path) -> None:
    default = config_from_env(_env(tmp_path))
    assert default.notify_poll_seconds == 5
    assert default.notify_batch_size == 10

    custom = config_from_env(
        _env(
            tmp_path,
            **{
                NOTIFY_POLL_SECONDS_ENV: "1",
                NOTIFY_BATCH_SIZE_ENV: "100",
            },
        )
    )
    assert custom.notify_poll_seconds == 1
    assert custom.notify_batch_size == 100
    # repr still has no token/secret fields.
    assert "token" not in repr(custom).lower()


@pytest.mark.parametrize(
    ("name", "value", "code"),
    [
        (NOTIFY_POLL_SECONDS_ENV, "0", "notify_poll_seconds_invalid"),
        (NOTIFY_POLL_SECONDS_ENV, "61", "notify_poll_seconds_invalid"),
        (NOTIFY_POLL_SECONDS_ENV, "abc", "notify_poll_seconds_invalid"),
        (NOTIFY_POLL_SECONDS_ENV, "1.5", "notify_poll_seconds_invalid"),
        (NOTIFY_BATCH_SIZE_ENV, "0", "notify_batch_size_invalid"),
        (NOTIFY_BATCH_SIZE_ENV, "101", "notify_batch_size_invalid"),
        (NOTIFY_BATCH_SIZE_ENV, "-1", "notify_batch_size_invalid"),
        (NOTIFY_BATCH_SIZE_ENV, "ten", "notify_batch_size_invalid"),
    ],
)
def test_notify_settings_reject_out_of_range_or_non_numeric(
    tmp_path: Path, name: str, value: str, code: str
) -> None:
    with pytest.raises(WeChatConfigError) as excinfo:
        config_from_env(_env(tmp_path, **{name: value}))
    assert excinfo.value.code == code


def test_config_dataclass_validates_notify_settings(tmp_path: Path) -> None:
    credential = _cred(tmp_path)
    config = WeChatBridgeConfig(credential_path=credential, company_id=1)
    assert config.notify_poll_seconds == 5
    assert config.notify_batch_size == 10
    for kwargs, code in (
        ({"notify_poll_seconds": 0}, "notify_poll_seconds_invalid"),
        ({"notify_poll_seconds": 61}, "notify_poll_seconds_invalid"),
        ({"notify_poll_seconds": True}, "notify_poll_seconds_invalid"),
        ({"notify_batch_size": 0}, "notify_batch_size_invalid"),
        ({"notify_batch_size": 101}, "notify_batch_size_invalid"),
        ({"notify_batch_size": True}, "notify_batch_size_invalid"),
    ):
        with pytest.raises(WeChatConfigError) as excinfo:
            WeChatBridgeConfig(credential_path=credential, company_id=1, **kwargs)
        assert excinfo.value.code == code


# --- run.py wiring -------------------------------------------------------------


@pytest.mark.parametrize("environment", [None, "", "production", "prod"])
def test_serve_rejects_unlabelled_or_production_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    environment: str | None,
) -> None:
    monkeypatch.setenv(CREDENTIAL_PATH_ENV, str(_cred(tmp_path)))
    monkeypatch.setenv(COMPANY_ID_ENV, "7")
    if environment is None:
        monkeypatch.delenv("AJAIMGR_ENV", raising=False)
    else:
        monkeypatch.setenv("AJAIMGR_ENV", environment)

    def fail_adapter(**kwargs: Any) -> Any:
        raise AssertionError("adapter must not be built when the env is refused")

    monkeypatch.setattr(run_module, "WeChatBotAdapter", fail_adapter)
    assert run_module.main(["serve"]) == 2


def test_serve_starts_delivery_after_login_and_cancels_after_polling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    adapters: list[Any] = []
    workers: list[Any] = []

    class FakeAdapter:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.handlers: list[Any] = []
            self.sent: list[tuple[str, str]] = []
            adapters.append(self)

        def on_message(self, handler: Any) -> None:
            self.handlers.append(handler)

        async def login(self) -> None:
            events.append("login")

        async def start(self) -> None:
            await asyncio.sleep(0)  # let the delivery task start first
            events.append("poll_started")

        def stop(self) -> None:
            events.append("stop")

        async def send_text(self, user_id: str, text: str) -> SendResult:
            self.sent.append((user_id, text))
            return SendResult(True, SEND_OK)

    class FakeWorker:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            workers.append(self)

        async def run(self) -> None:
            events.append("worker_started")
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                events.append("worker_cancelled")
                raise

    monkeypatch.setenv("AJAIMGR_ENV", "test")
    monkeypatch.setenv(CREDENTIAL_PATH_ENV, str(_cred(tmp_path)))
    monkeypatch.setenv(COMPANY_ID_ENV, "7")
    monkeypatch.setenv(NOTIFY_POLL_SECONDS_ENV, "3")
    monkeypatch.setenv(NOTIFY_BATCH_SIZE_ENV, "4")
    monkeypatch.setattr(run_module, "_credential_permissions_ok", lambda _path: True)
    monkeypatch.setattr(run_module, "WeChatBotAdapter", FakeAdapter)
    monkeypatch.setattr(run_module, "GovernanceNotificationWorker", FakeWorker)

    built: list[tuple[str, Any]] = []
    original_build = run_module.build_channel

    def recording_build(name: str, **kwargs: Any) -> Any:
        built.append((name, kwargs.get("sdk")))
        return original_build(name, **kwargs)

    monkeypatch.setattr(run_module, "build_channel", recording_build)

    assert run_module.main(["serve"]) == 0

    assert events == [
        "login",
        "worker_started",
        "poll_started",
        "worker_cancelled",
    ]
    assert len(adapters) == 1
    adapter = adapters[0]
    assert adapter.sent == []  # no network/real send during wiring test
    assert built == [("weixin", adapter)]
    assert len(workers) == 1
    worker = workers[0]
    kwargs = worker.kwargs
    from app.db.session import SessionLocal

    assert kwargs["session_factory"] is SessionLocal
    assert kwargs["channel"].name == "weixin"
    assert kwargs["company_id"] == 7
    assert kwargs["poll_seconds"] == 3
    assert kwargs["batch_size"] == 4


def test_serve_login_failure_never_starts_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []

    class FakeAdapter:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

        def on_message(self, handler: Any) -> None:
            return None

        async def login(self) -> None:
            raise RuntimeError("login failed")

        async def start(self) -> None:  # pragma: no cover - not reached
            events.append("poll_started")

        def stop(self) -> None:
            return None

        async def send_text(self, user_id: str, text: str) -> SendResult:
            return SendResult(True, SEND_OK)

    class FakeWorker:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

        async def run(self) -> None:
            events.append("worker_started")

    monkeypatch.setenv("AJAIMGR_ENV", "test")
    monkeypatch.setenv(CREDENTIAL_PATH_ENV, str(_cred(tmp_path)))
    monkeypatch.setenv(COMPANY_ID_ENV, "7")
    monkeypatch.setattr(run_module, "_credential_permissions_ok", lambda _path: True)
    monkeypatch.setattr(run_module, "WeChatBotAdapter", FakeAdapter)
    monkeypatch.setattr(run_module, "GovernanceNotificationWorker", FakeWorker)

    assert run_module.main(["serve"]) == 1
    assert events == []


def test_help_mentions_notification_delivery(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        run_module.main(["--help"])
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    assert "notification delivery" in captured.out
