"""Nextcloud MCP 上游适配器的稳定错误码。

设计约定
--------

* ``code`` 是稳定的内部错误码，可直接进审计与日志；``detail`` 只允许
  HTTP 状态码、字节数、响应头名等非敏感计数，**绝不**包含上游业务内容
  （W3-38 §3.7：上游的业务拒绝是 HTTP 200 + ``isError`` / JSON-RPC error，
  其内容只进 MCP 响应，不进日志）或凭据（透传模型，ADR-011 §3.10）。
* ``__str__`` / ``__repr__`` 只输出错误码，保证异常被打印时也不会泄漏。
* fail closed：任何无法判定的上游结果都映射为一个错误码，绝不放行。
"""

from __future__ import annotations

__all__ = [
    "NextcloudConfigError",
    "NextcloudUpstreamError",
]


class NextcloudConfigError(Exception):
    """配置缺失或非法。``code`` 是稳定、可记录的内部原因（同 wechat 惯例）。"""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)

    def __str__(self) -> str:
        return self.code


class NextcloudUpstreamError(Exception):
    """上游交互失败的稳定错误码封装。

    属性：

    * ``code``：稳定错误码（见 :data:`ERROR_CODES`）；
    * ``status``：上游 HTTP 状态码（无则 ``None``）；
    * ``detail``：非敏感计数（状态码 / 字节数 / 头名），供审计；
    * ``www_authenticate``：401 / 403 响应的 ``WWW-Authenticate`` 挑战原值
      （RFC 9728 元数据，不含凭据；ADR-011 §3.9 第 7 条要求保留给客户端）。

    ``__str__`` / ``__repr__`` 只含错误码；``detail`` 与挑战值仅作为属性
    存在，供调用方记录或转发，不会随异常文本扩散。
    """

    def __init__(
        self,
        code: str,
        *,
        status: int | None = None,
        detail: str = "",
        www_authenticate: str | None = None,
    ) -> None:
        self.code = code
        self.status = status
        self.detail = detail
        self.www_authenticate = www_authenticate
        super().__init__(code)

    def __str__(self) -> str:
        return self.code

    def __repr__(self) -> str:
        return f"NextcloudUpstreamError({self.code!r})"
