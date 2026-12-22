"""``wechatbot`` SDK 的薄适配层（B1）。

设计约束（见 ``docs/integrations/clients/wechat.md`` §5）：

* SDK 只在**运行时**导入；未安装 SDK 时不污染应用其它模块的导入；
* Bridge 依赖 :class:`WeChatSdk` 协议，测试可用假实现驱动，无需网络/真实账号；
* SDK 的 ``send`` 在冷用户上会抛 ``NoContextError``；``reply`` 对入站消息通常带有
  context。适配器仍对 ``reply`` 的 ``NoContextError`` 做防御性映射，其它发送失败
  也可能发生：一律翻译成**稳定失败码**，不把 SDK 异常文本暴露给用户或写进日志；
* SDK v0.3.0 的 ``_log`` 会把 ``user_id`` 与错误文本直接写到 stderr。本适配器
  覆盖该私有方法并丢弃消息（固定版本 0.3.0），避免 journal 记录渠道用户明文；
* QR URL 默认由 SDK 写 stderr。适配器**只**通过调用方提供的回调展示 QR，且
  回调必须自行保证只在交互式终端输出；回调缺失时失败关闭。
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

logger = logging.getLogger("app.integrations.wechat.sdk")

__all__ = [
    "REPLY_NO_CONTEXT",
    "REPLY_NOT_READY",
    "REPLY_OK",
    "REPLY_SEND_FAILED",
    "SEND_FAILED",
    "SEND_NO_CONTEXT",
    "SEND_NOT_LOGGED_IN",
    "SEND_NOT_READY",
    "SEND_OK",
    "SEND_SESSION_EXPIRED",
    "ReplyResult",
    "SendResult",
    "WeChatBotAdapter",
    "WeChatSdk",
    "WeChatSdkError",
    "WeChatSender",
]

#: 回复成功。
REPLY_OK = "reply_ok"
#: 冷用户 / 无 context_token：SDK 无法主动创建 context。
REPLY_NO_CONTEXT = "reply_no_context"
#: 其它发送失败（网络/API/媒体等）。
REPLY_SEND_FAILED = "reply_send_failed"
#: 适配器尚未登录 / 尚未构建 bot。
REPLY_NOT_READY = "reply_not_ready"

#: 主动发送成功（治理通知渠道稳定码）。
SEND_OK = "wechat_ok"
#: 尚未构建 bot / 尚未登录。
SEND_NOT_READY = "wechat_not_ready"
#: 冷用户：SDK 没有该用户的 context_token。
SEND_NO_CONTEXT = "wechat_no_context"
#: 未登录（``_require_creds`` 的 ``RuntimeError``）或 ``AuthError``。
SEND_NOT_LOGGED_IN = "wechat_not_logged_in"
#: ``ApiError.is_session_expired``（errcode ``-14``）。
SEND_SESSION_EXPIRED = "wechat_session_expired"
#: 其它一切发送失败（含 SDK 导入失败）。
SEND_FAILED = "wechat_send_failed"

MessageHandler = Callable[[Any], Awaitable[str | None] | str | None]


class WeChatSdkError(Exception):
    """适配器层的稳定失败（不携带 SDK 原始文本）。"""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ReplyResult:
    """一次回复尝试的结果；``code`` 是稳定码，不含消息正文。"""

    ok: bool
    code: str


@dataclass(frozen=True)
class SendResult:
    """一次主动发送尝试的结果；``code`` 是稳定码，不含消息正文或用户标识。"""

    ok: bool
    code: str


@runtime_checkable
class WeChatSdk(Protocol):
    """Bridge 需要的 SDK 能力（假实现只需这四个方法）。"""

    def on_message(self, handler: MessageHandler) -> None:
        ...

    async def reply(self, message: Any, text: str) -> ReplyResult:
        ...

    async def start(self) -> None:
        ...

    def stop(self) -> None:
        ...


@runtime_checkable
class WeChatSender(Protocol):
    """主动发送能力（治理通知渠道使用；假实现只需 ``send_text``）。"""

    async def send_text(self, user_id: str, text: str) -> SendResult:
        ...


def _import_send_errors() -> tuple[type[Exception], type[Exception], type[Exception]]:
    """延迟导入主动发送的错误类型（保持 SDK 运行时导入纪律）。"""
    from wechatbot.errors import ApiError, AuthError, NoContextError

    return NoContextError, ApiError, AuthError


def _import_sdk() -> tuple[Any, type[Exception], type[Exception]]:
    """延迟导入 SDK，返回 ``(WeChatBot, NoContextError, WeChatBotError)``。"""
    from wechatbot import (  # noqa: PLC0415 - 运行时导入是刻意设计
        NoContextError,
        WeChatBot,
        WeChatBotError,
    )

    return WeChatBot, NoContextError, WeChatBotError


class WeChatBotAdapter:
    """把 ``wechatbot.WeChatBot`` 适配为 :class:`WeChatSdk`。"""

    def __init__(
        self,
        *,
        credential_path: str | Path,
        on_qr_url: Callable[[str], None] | None = None,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        self._credential_path = Path(credential_path)
        self._on_qr_url = on_qr_url
        self._on_error = on_error
        self._bot: Any | None = None
        self._handler: MessageHandler | None = None

    # -- construction ---------------------------------------------------

    def _build_bot(self) -> Any:
        if self._bot is not None:
            return self._bot
        WeChatBot, _, _ = _import_sdk()
        bot = WeChatBot(
            cred_path=str(self._credential_path),
            on_qr_url=self._handle_qr_url,
            on_scanned=lambda: None,
            on_expired=lambda: None,
            on_error=self._handle_sdk_error,
        )
        # v0.3.0 的 ``_log`` 会写 user_id / 错误原文到 stderr。部署把 stderr 收进
        # journal，因此必须丢弃；固定版本下这是最窄的拦截点。
        bot._log = self._quiet_sdk_log  # noqa: SLF001 - pinned SDK workaround
        self._bot = bot
        return bot

    @staticmethod
    def _quiet_sdk_log(_message: str) -> None:
        return None

    def _handle_qr_url(self, url: str) -> None:
        if self._on_qr_url is None:
            raise WeChatSdkError("qr_login_requires_interactive_terminal")
        self._on_qr_url(url)

    def _handle_sdk_error(self, error: Exception) -> None:
        code = (
            "qr_required"
            if isinstance(error, WeChatSdkError)
            else "sdk_error"
        )
        if self._on_error is not None:
            self._on_error(code)
        if code == "qr_required":
            self.stop()

    # -- WeChatSdk protocol --------------------------------------------

    def on_message(self, handler: MessageHandler) -> None:
        bot = self._build_bot()
        self._handler = handler

        async def _wrapped(message: Any) -> None:
            result = handler(message)
            if inspect.isawaitable(result):
                result = await result
            if result is not None:
                reply = await self.reply(message, result)
                if not reply.ok:
                    # Stable code only: never log message text or channel ids.
                    logger.warning(
                        "wechat_bridge reply_failed code=%s", reply.code
                    )

        bot.on_message(_wrapped)

    async def reply(self, message: Any, text: str) -> ReplyResult:
        if self._bot is None:
            return ReplyResult(False, REPLY_NOT_READY)
        try:
            _, no_context_error, sdk_error = _import_sdk()
        except Exception:  # noqa: BLE001 - 导入失败也只是稳定失败
            return ReplyResult(False, REPLY_SEND_FAILED)
        try:
            await self._bot.reply(message, text)
        except no_context_error:
            return ReplyResult(False, REPLY_NO_CONTEXT)
        except sdk_error:
            return ReplyResult(False, REPLY_SEND_FAILED)
        except Exception:  # noqa: BLE001 - 发送边界统一稳定失败
            return ReplyResult(False, REPLY_SEND_FAILED)
        return ReplyResult(True, REPLY_OK)

    async def send_text(self, user_id: str, text: str) -> SendResult:
        """主动向已存在 context 的用户发送文本，失败一律映射为稳定码。

        ``NoContextError``（冷用户）的异常文本含渠道用户标识，``RuntimeError`` /
        ``AuthError`` / ``ApiError`` 等也可能携带内部细节：本方法只记录稳定码与
        异常类型名，绝不记录异常文本、消息正文或用户标识。
        """
        if self._bot is None:
            return SendResult(False, SEND_NOT_READY)
        try:
            no_context_error, api_error, auth_error = _import_send_errors()
        except Exception:  # noqa: BLE001 - 导入失败也只是稳定失败
            return SendResult(False, SEND_FAILED)
        try:
            await self._bot.send(user_id, text)
        except no_context_error as exc:
            self._log_send_failure(SEND_NO_CONTEXT, exc)
            return SendResult(False, SEND_NO_CONTEXT)
        except api_error as exc:
            code = (
                SEND_SESSION_EXPIRED
                if getattr(exc, "is_session_expired", False)
                else SEND_FAILED
            )
            self._log_send_failure(code, exc)
            return SendResult(False, code)
        except auth_error as exc:
            self._log_send_failure(SEND_NOT_LOGGED_IN, exc)
            return SendResult(False, SEND_NOT_LOGGED_IN)
        except RuntimeError as exc:
            # SDK ``_require_creds`` raises RuntimeError("Not logged in ...").
            self._log_send_failure(SEND_NOT_LOGGED_IN, exc)
            return SendResult(False, SEND_NOT_LOGGED_IN)
        except Exception as exc:  # noqa: BLE001 - 发送边界统一稳定失败
            self._log_send_failure(SEND_FAILED, exc)
            return SendResult(False, SEND_FAILED)
        return SendResult(True, SEND_OK)

    @staticmethod
    def _log_send_failure(code: str, exc: BaseException) -> None:
        # Stable code + exception type only: exception text carries user ids.
        logger.warning(
            "wechat_send_failed code=%s exception=%s",
            code,
            type(exc).__name__,
        )

    async def login(self) -> None:
        """执行/复用 QR 登录（仅交互式 owner 会话应调用）。"""
        await self._build_bot().login()

    async def start(self) -> None:
        """登录（复用已存凭据）后进入长轮询。"""
        bot = self._build_bot()
        await bot.login()
        await bot.start()

    def stop(self) -> None:
        if self._bot is not None:
            self._bot.stop()
