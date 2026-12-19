"""Nextcloud 凭据的进程内封装：只透传、不解析、不存储。

透传模型（ADR-011 §3.10）：凭据只存在于请求处理期间，适配器不落库、不缓存
凭据本身、不解析凭据内容。本类持有**完整的 ``Authorization`` 头值**（含
scheme），透传即原样注入请求头；适配器从不拆出用户名 / 口令 / 令牌，因此
没有"忘记脱敏某个字段"的风险。

``repr`` / ``str`` 恒为遮蔽形式；真实值只能经 :attr:`secret` 显式取得
（仅供传输层注入 ``Authorization`` 头）。适配器不接触刷新令牌，不实现
令牌端点调用。
"""

from __future__ import annotations

__all__ = [
    "NextcloudCredentials",
]

#: 允许的认证 scheme 闭集（W3-38 §3.1：Basic 与 OAuth Bearer 两条认证路径）。
_ALLOWED_SCHEMES = ("Basic", "Bearer")


class NextcloudCredentials:
    """一次请求处理期内的 Nextcloud 凭据。

    * ``authorization``：完整 ``Authorization`` 头值（如 ``"Basic <base64>"``、
      ``"Bearer <token>"``）；构造时只校验 scheme 前缀，不解析其余部分。
    * ``scheme``：派生属性，``Basic`` 或 ``Bearer``（大小写敏感，闭集）。
    * ``secret``：完整头值，仅供传输层注入请求头。
    * ``cache_key_material``：HMAC-SHA256 的消息输入（回验缓存的键材料，
      ADR-011 §3.10 第 2 条）——就是头值本身，映射为 HMAC 后才落进缓存键。

    ``repr`` / ``str`` 恒为遮蔽形式，不含凭据任何片段。
    """

    __slots__ = ("_authorization",)

    def __init__(self, authorization: str) -> None:
        value = authorization.strip()
        if not value or value != authorization:
            raise ValueError("credentials_whitespace")
        scheme = value.split(" ", 1)[0]
        if scheme not in _ALLOWED_SCHEMES:
            raise ValueError("credentials_scheme_invalid")
        if len(value.split(" ", 1)) != 2 or not value.split(" ", 1)[1].strip():
            raise ValueError("credentials_value_empty")
        object.__setattr__(self, "_authorization", value)

    @classmethod
    def from_authorization_header(cls, value: str) -> NextcloudCredentials:
        """从调用方收到的 ``Authorization`` 头值构造；非法即拒绝（fail closed）。

        不解码 Basic 的 base64、不解析 Bearer 令牌——适配器不需要、也不允许
        接触凭据的内部结构。
        """
        return cls(value)

    @property
    def scheme(self) -> str:
        return self._authorization.split(" ", 1)[0]

    @property
    def secret(self) -> str:
        """完整 ``Authorization`` 头值。仅供传输层注入请求头，禁止记录。"""
        return self._authorization

    def cache_key_material(self) -> str:
        """回验缓存键的 HMAC 消息输入（完整头值）。"""
        return self._authorization

    def __repr__(self) -> str:
        return f"NextcloudCredentials({self.scheme} <redacted>)"

    def __str__(self) -> str:
        return repr(self)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, NextcloudCredentials):
            return NotImplemented
        return self._authorization == other._authorization

    def __hash__(self) -> int:
        return hash(self._authorization)
