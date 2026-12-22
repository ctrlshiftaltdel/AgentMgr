"""可插拔通知渠道层：接口 + 注册（Issue #115，ADR-011 §3.8）。

投递 Worker 只依赖 :class:`NotificationChannel` 协议与注册表；本期只注册
``weixin`` 一个渠道，它包装 #104 B1 Bridge 的共享 SDK 适配器
（:class:`WeChatBotAdapter`）的主动发送能力。渠道层**不**做授权、审批或决定
逻辑，也不修改任何任务状态。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from app.integrations.wechat.sdk import WeChatSender

__all__ = [
    "DeliveryResult",
    "NotificationChannel",
    "ChannelRegistryError",
    "WEIXIN_CHANNEL",
    "WeChatNotificationChannel",
    "build_channel",
    "get_channel_factory",
    "register_channel",
    "registered_channels",
    "unregister_channel",
]

WEIXIN_CHANNEL = "weixin"

_UNKNOWN_CHANNEL_CODE = "notification_channel_unknown"


@dataclass(frozen=True)
class DeliveryResult:
    """Result of one channel delivery attempt (stable code, no message text)."""

    ok: bool
    code: str


@runtime_checkable
class NotificationChannel(Protocol):
    """A delivery channel: a stable name and one async send entry."""

    name: str

    async def send(self, external_user_id: str, text: str) -> DeliveryResult:
        ...


class ChannelRegistryError(Exception):
    """Channel registry lookup/registration failure with a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


_CHANNEL_FACTORIES: dict[str, Callable[..., NotificationChannel]] = {}


def register_channel(
    name: str, factory: Callable[..., NotificationChannel]
) -> None:
    """Register a channel factory under ``name`` (closed registry, no overrides)."""
    if not isinstance(name, str) or not name.strip():
        raise ChannelRegistryError("notification_channel_name_invalid")
    if not callable(factory):
        raise ChannelRegistryError("notification_channel_factory_invalid")
    if name in _CHANNEL_FACTORIES:
        raise ChannelRegistryError("notification_channel_already_registered")
    _CHANNEL_FACTORIES[name] = factory


def unregister_channel(name: str) -> None:
    """Remove a registered channel (test/lifecycle helper)."""
    _CHANNEL_FACTORIES.pop(name, None)


def registered_channels() -> tuple[str, ...]:
    """Names currently registered (sorted; ``("weixin",)`` by default)."""
    return tuple(sorted(_CHANNEL_FACTORIES))


def get_channel_factory(name: str) -> Callable[..., NotificationChannel]:
    """Look up a channel factory; unknown name is a stable error."""
    factory = _CHANNEL_FACTORIES.get(name)
    if factory is None:
        raise ChannelRegistryError(_UNKNOWN_CHANNEL_CODE)
    return factory


def build_channel(name: str, **kwargs: Any) -> NotificationChannel:
    """Build a registered channel (unknown name → :class:`ChannelRegistryError`)."""
    return get_channel_factory(name)(**kwargs)


class WeChatNotificationChannel:
    """``weixin`` channel wrapping the shared B1 SDK adapter's ``send_text``."""

    name = WEIXIN_CHANNEL

    def __init__(self, *, sdk: WeChatSender) -> None:
        if sdk is None or not callable(getattr(sdk, "send_text", None)):
            raise ChannelRegistryError("notification_channel_sdk_invalid")
        self._sdk = sdk

    async def send(self, external_user_id: str, text: str) -> DeliveryResult:
        result = await self._sdk.send_text(external_user_id, text)
        return DeliveryResult(ok=bool(result.ok), code=str(result.code))


def _weixin_channel_factory(*, sdk: WeChatSender) -> NotificationChannel:
    return WeChatNotificationChannel(sdk=sdk)


register_channel(WEIXIN_CHANNEL, _weixin_channel_factory)
