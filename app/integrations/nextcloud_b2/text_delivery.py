"""Authorized text & listing delivery builder, preview renderer and memory store (#245).

Operates strictly on raw upstream ``ToolCallOutcome`` blocks (never on a
possibly truncated ``ReadView``).  ``PendingConsentStore`` is a dedicated
single-process in-memory store separate from ``OneTimeStore``: it enforces the
single absolute deadline ``handoff.settled_at + 120s`` using both UTC wall
time and monotonic time, never evicts existing entries when full or on forged
cookies, and supports background expiration purging from the B2 lifespan.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import secrets
import threading
import time
import unicodedata
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from app.integrations.nextcloud import ToolCallOutcome
from app.integrations.nextcloud_b2.read_projection_values import (
    _file_type,
    _modified,
)

__all__ = [
    "ALLOWED_CHARSETS",
    "ALLOWED_FILE_TYPES",
    "ALLOWED_LINE_ENDINGS",
    "DEFAULT_PENDING_CONSENT_MAX_ENTRIES",
    "MAX_CANONICAL_PAYLOAD_BYTES",
    "MAX_DUPLICATE_NAMES",
    "MAX_ITEMS",
    "MAX_NAME_CHARS",
    "MAX_PATH_CHARS",
    "MAX_TEXT_BYTES",
    "PENDING_CONSENT_PURGE_INTERVAL_SECONDS",
    "ConsumeResult",
    "DeliveryBuildResult",
    "PendingConsentEntry",
    "PendingConsentStore",
    "PendingConsentStoreFull",
    "build_delivery_payload",
    "canonical_delivery_json",
    "render_consent_preview_html",
    "render_pre_text",
]

SERVICE_ID = "nextcloud_mcp"
MAX_TEXT_BYTES = 32_768
MAX_CANONICAL_PAYLOAD_BYTES = 65_536
MAX_ITEMS = 50
MAX_PATH_CHARS = 512
MAX_NAME_CHARS = 255
MAX_DUPLICATE_NAMES = 25
MAX_ITEM_SIZE = 2**53
DEFAULT_PENDING_CONSENT_MAX_ENTRIES = 64
PENDING_CONSENT_PURGE_INTERVAL_SECONDS = 30.0

ALLOWED_FILE_TYPES: frozenset[str] = frozenset(
    {"folder", "pdf", "office", "audio", "image", "text", "video", "other"}
)
ALLOWED_LINE_ENDINGS: frozenset[str] = frozenset({"LF", "CRLF", "mixed", "none"})
ALLOWED_CHARSETS: frozenset[str] = frozenset({"utf-8", "us-ascii"})


@dataclass(frozen=True)
class DeliveryBuildResult:
    """Result of validating an upstream raw ``ToolCallOutcome`` for delivery."""

    ok: bool
    payload_kind: str
    payload: dict[str, Any] | None = field(default=None, repr=False)
    canonical_bytes: bytes | None = field(default=None, repr=False)
    canonical_sha256: str | None = None
    reason_code: str | None = None


@dataclass(frozen=True)
class PendingConsentEntry:
    """Exact delivery payload staged in memory awaiting one-click confirmation."""

    handoff_id: str
    payload_kind: str
    payload: dict[str, Any] = field(repr=False)
    content_bytes: int
    canonical_sha256: str
    settled_at: datetime
    consent_expires_at: datetime


@dataclass(frozen=True)
class ConsumeResult:
    """Typed outcome of ``PendingConsentStore.consume``."""

    entry: PendingConsentEntry | None
    error_code: Literal["consent_expired", "csrf_invalid"] | None


class PendingConsentStoreFull(Exception):
    """Raised when ``PendingConsentStore`` is at capacity (no eviction)."""


@dataclass
class _StoredConsent:
    entry: PendingConsentEntry
    session_id: str
    csrf_token: str
    expires_at_utc: datetime
    expires_at_mono: float


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _utc_iso(value: datetime) -> str:
    return _aware(value).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_json_domain(value: Any) -> None:
    """Allow strictly ``str``, ``bool``, ``int``, ``None``, ``list``, ``dict``."""
    if value is None or isinstance(value, (bool, str)):
        return
    if type(value) is int:
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_domain(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("delivery JSON keys must be strings")
            _validate_json_domain(item)
        return
    raise ValueError("unsupported delivery JSON value type")


def canonical_delivery_json(payload: Mapping[str, Any]) -> bytes:
    """Deterministic UTF-8 JSON bytes used for size checks, SHA-256 and round-trip."""
    if not isinstance(payload, Mapping):
        raise ValueError("delivery payload must be a mapping")
    normalized = dict(payload)
    _validate_json_domain(normalized)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _is_safe_string(value: str, *, allow_text_whitespace: bool) -> bool:
    length = len(value)
    for idx, ch in enumerate(value):
        if ch == "\x00":
            return False
        category = unicodedata.category(ch)
        if category in ("Cs", "Cf"):
            return False
        if category == "Cc":
            if not allow_text_whitespace:
                return False
            if ch in ("\n", "\t"):
                continue
            if ch == "\r":
                if idx + 1 < length and value[idx + 1] == "\n":
                    continue
                return False
            return False
    return True


def _validate_path(path: Any) -> bool:
    if not isinstance(path, str):
        return False
    if not path or len(path) > MAX_PATH_CHARS or not path.startswith("/"):
        return False
    if not _is_safe_string(path, allow_text_whitespace=False):
        return False
    if "\\" in path or "//" in path:
        return False
    if len(path) > 1:
        if path.endswith("/"):
            return False
        for seg in path[1:].split("/"):
            if seg in ("", ".", ".."):
                return False
    return True


def _validate_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    if not name or len(name) > MAX_NAME_CHARS:
        return False
    if not _is_safe_string(name, allow_text_whitespace=False):
        return False
    if "/" in name or "\\" in name or name in (".", ".."):
        return False
    return True


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError("duplicate_json_key")
    return doc


def _reject_constant(_value: str) -> Any:
    raise ValueError("non_finite_number")


def _parse_strict_json(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_unique_keys,
        parse_constant=_reject_constant,
    )


def _normalize_text_mime(raw_mime: Any) -> str | None:
    if not isinstance(raw_mime, str) or not _is_safe_string(
        raw_mime, allow_text_whitespace=False
    ):
        return None
    parts = [part.strip() for part in raw_mime.split(";")]
    if not parts or parts[0].lower() != "text/plain":
        return None
    if len(parts) == 1:
        return "text/plain"
    if len(parts) > 2:
        return None
    param = parts[1]
    if not param or "=" not in param:
        return None
    key, value = param.split("=", 1)
    if key.strip().lower() != "charset":
        return None
    charset = value.strip()
    if len(charset) >= 2 and charset[0] == '"' and charset[-1] == '"':
        charset = charset[1:-1]
    charset_lower = charset.lower()
    if charset_lower not in ALLOWED_CHARSETS:
        return None
    return f"text/plain; charset={charset_lower}"


def _detect_line_endings(text: str) -> str:
    has_crlf = "\r\n" in text
    has_lf = "\n" in text.replace("\r\n", "")
    if has_crlf and has_lf:
        return "mixed"
    if has_crlf:
        return "CRLF"
    if has_lf:
        return "LF"
    return "none"


def _normalize_modified(value: Any) -> str | None:
    formatted = _modified(value)
    if formatted is not None:
        return formatted
    if not isinstance(value, str) or not _is_safe_string(
        value, allow_text_whitespace=False
    ):
        return None
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _refuse(payload_kind: str, reason_code: str) -> DeliveryBuildResult:
    return DeliveryBuildResult(
        ok=False,
        payload_kind=payload_kind,
        reason_code=reason_code,
    )


def _finalize(payload_kind: str, payload: dict[str, Any]) -> DeliveryBuildResult:
    try:
        encoded = canonical_delivery_json(payload)
    except ValueError:
        return _refuse(payload_kind, "invalid_string_value")
    if len(encoded) > MAX_CANONICAL_PAYLOAD_BYTES:
        return _refuse(payload_kind, "payload_too_large")
    return DeliveryBuildResult(
        ok=True,
        payload_kind=payload_kind,
        payload=payload,
        canonical_bytes=encoded,
        canonical_sha256=hashlib.sha256(encoded).hexdigest(),
    )


def _build_files_read(
    outcome: ToolCallOutcome,
    *,
    requested_arguments: Mapping[str, Any],
    retrieved_at: datetime,
) -> DeliveryBuildResult:
    content = outcome.content
    if len(content) != 2:
        return _refuse("files_read", "unsupported_content_shape")
    text_block, meta_block = content[0], content[1]
    if (
        not isinstance(text_block, Mapping)
        or text_block.get("type") != "text"
        or not isinstance(text_block.get("text"), str)
        or not isinstance(meta_block, Mapping)
        or meta_block.get("type") != "text"
        or not isinstance(meta_block.get("text"), str)
    ):
        return _refuse("files_read", "unsupported_content_shape")

    try:
        meta = _parse_strict_json(meta_block["text"])
    except (ValueError, RecursionError):
        return _refuse("files_read", "invalid_metadata_json")
    if not isinstance(meta, dict):
        return _refuse("files_read", "invalid_metadata_json")

    if meta.get("text_layer") is False:
        return _refuse("files_read", "text_layer_missing")
    notice = meta.get("notice")
    if notice is not None and (not isinstance(notice, str) or notice.strip() != ""):
        return _refuse("files_read", "text_layer_missing")

    mime = _normalize_text_mime(meta.get("mime"))
    if mime is None:
        return _refuse("files_read", "unsupported_mime")

    path = meta.get("path")
    if not _validate_path(path):
        return _refuse("files_read", "invalid_path")
    if not path.lower().endswith(".txt"):
        return _refuse("files_read", "unsupported_extension")
    requested_path = requested_arguments.get("path")
    if not isinstance(requested_path, str) or path != requested_path:
        return _refuse("files_read", "path_mismatch")

    upstream_size = meta.get("size")
    if type(upstream_size) is not int or upstream_size < 0:
        return _refuse("files_read", "invalid_metadata_json")
    if upstream_size > MAX_TEXT_BYTES:
        return _refuse("files_read", "file_too_large")

    raw_text = text_block["text"]
    if not _is_safe_string(raw_text, allow_text_whitespace=True):
        return _refuse("files_read", "text_invalid_control")
    text_bytes = raw_text.encode("utf-8")
    if len(text_bytes) > MAX_TEXT_BYTES:
        return _refuse("files_read", "text_too_large")

    payload: dict[str, Any] = {
        "service": SERVICE_ID,
        "path": path,
        "mime": mime,
        "upstream_reported_size": upstream_size,
        "delivered_text_bytes": len(text_bytes),
        "delivered_text_sha256": hashlib.sha256(text_bytes).hexdigest(),
        "line_endings": _detect_line_endings(raw_text),
        "retrieved_at": _utc_iso(retrieved_at),
        "content_is_untrusted_data": True,
        "text": raw_text,
    }
    return _finalize("files_read", payload)


def _validate_listing_item(row: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(row, dict):
        return None, "invalid_item_shape"
    is_dir = row.get("isDir")
    if type(is_dir) is not bool:
        return None, "invalid_item_shape"

    path = row.get("path")
    if not isinstance(path, str):
        return None, "invalid_item_shape"
    if not _validate_path(path):
        return None, "invalid_path"

    name = row.get("name")
    if not isinstance(name, str):
        return None, "invalid_item_shape"
    if not _validate_name(name):
        return None, "invalid_string_value"

    raw_size = row.get("size")
    if is_dir:
        size: int | None = None
    elif raw_size is None:
        size = None
    elif type(raw_size) is int and 0 <= raw_size <= MAX_ITEM_SIZE:
        size = raw_size
    else:
        return None, "invalid_item_shape"

    file_type = "folder" if is_dir else (_file_type(row.get("contentType")) or "other")
    if file_type not in ALLOWED_FILE_TYPES:
        file_type = "other"

    return (
        {
            "path": path,
            "name": name,
            "is_dir": is_dir,
            "type": file_type,
            "size": size,
            "modified": _normalize_modified(row.get("mtime")),
        },
        None,
    )


def _compute_duplicate_names(items: list[dict[str, Any]]) -> list[str]:
    groups: dict[str, list[str]] = {}
    for item in items:
        key = item["name"].casefold()
        groups.setdefault(key, []).append(item["name"])
    duplicates: set[str] = set()
    for names in groups.values():
        if len(names) >= 2:
            duplicates.update(names)
    return sorted(duplicates)[:MAX_DUPLICATE_NAMES]


def _build_listing(
    tool_name: Literal["files_list", "files_search"],
    outcome: ToolCallOutcome,
    *,
    retrieved_at: datetime,
) -> DeliveryBuildResult:
    content = outcome.content
    if len(content) != 1:
        return _refuse(tool_name, "unsupported_content_shape")
    block = content[0]
    if (
        not isinstance(block, Mapping)
        or block.get("type") != "text"
        or not isinstance(block.get("text"), str)
    ):
        return _refuse(tool_name, "unsupported_content_shape")

    try:
        doc = _parse_strict_json(block["text"])
    except (ValueError, RecursionError):
        return _refuse(tool_name, "invalid_metadata_json")

    extra: dict[str, Any] = {}
    if tool_name == "files_list":
        if not isinstance(doc, list):
            return _refuse(tool_name, "unsupported_content_shape")
        raw_rows = doc
        source_truncated = False
    else:
        if not isinstance(doc, dict):
            return _refuse(tool_name, "unsupported_content_shape")
        search_mode = doc.get("search_mode")
        full_text_active = doc.get("full_text_active")
        raw_rows = doc.get("files")
        raw_truncated = doc.get("truncated", False)
        if (
            search_mode not in ("name_only", "content")
            or type(full_text_active) is not bool
            or not isinstance(raw_rows, list)
            or type(raw_truncated) is not bool
        ):
            return _refuse(tool_name, "invalid_item_shape")
        source_truncated = raw_truncated
        extra["search_mode"] = search_mode
        extra["full_text_active"] = full_text_active

    validated: list[dict[str, Any]] = []
    for row in raw_rows:
        item, err = _validate_listing_item(row)
        if err is not None or item is None:
            return _refuse(tool_name, err or "invalid_item_shape")
        validated.append(item)

    items = validated[:MAX_ITEMS]
    payload: dict[str, Any] = {
        "service": SERVICE_ID,
        "items": items,
        "duplicate_names": _compute_duplicate_names(items),
        "truncated": len(validated) > MAX_ITEMS,
        "source_truncated": source_truncated,
        "retrieved_at": _utc_iso(retrieved_at),
        "content_is_untrusted_data": True,
        **extra,
    }
    return _finalize(tool_name, payload)


def build_delivery_payload(
    tool_name: str,
    outcome: ToolCallOutcome,
    *,
    requested_arguments: Mapping[str, Any],
    retrieved_at: datetime | None = None,
) -> DeliveryBuildResult:
    """Validate raw ``outcome`` and construct the canonical delivery payload."""
    ts = _aware(retrieved_at) if retrieved_at is not None else datetime.now(UTC)
    if tool_name == "files_read":
        return _build_files_read(
            outcome, requested_arguments=requested_arguments, retrieved_at=ts
        )
    if tool_name in ("files_list", "files_search"):
        return _build_listing(tool_name, outcome, retrieved_at=ts)
    return _refuse(tool_name, "unsupported_content_shape")


def render_pre_text(text: str) -> str:
    """Render plain text inside ``<pre>`` preserving leading ``\\n`` and ``CRLF``.

    Follows WHATWG HTML input stream preprocessing and ``pre`` element parsing
    rules: the sentinel leading newline absorbs parser stripping, and ``&#13;``
    preserves ``U+000D`` in DOM ``textContent``.
    """
    escaped = html.escape(text, quote=True).replace("\r", "&#13;")
    return f"<pre>\n{escaped}</pre>"


def render_consent_preview_html(
    entry: PendingConsentEntry,
    *,
    csrf_token: str,
    action_url: str,
) -> str:
    """Render the exact staged payload for explicit one-click confirmation."""
    esc = html.escape
    payload = entry.payload
    meta_rows = [
        ("读单标识", entry.handoff_id),
        ("工具类型", entry.payload_kind),
        ("确认截止（UTC）", _utc_iso(entry.consent_expires_at)),
        ("规范载荷字节数", str(entry.content_bytes)),
        ("规范载荷 SHA-256", entry.canonical_sha256),
    ]
    sections: list[str] = []
    if entry.payload_kind == "files_read":
        meta_rows.extend(
            [
                ("文件路径", str(payload["path"])),
                ("MIME", str(payload["mime"])),
                ("上游报告大小（字节）", str(payload["upstream_reported_size"])),
                ("交付文本字节数", str(payload["delivered_text_bytes"])),
                ("交付文本 SHA-256", str(payload["delivered_text_sha256"])),
                ("换行类型", str(payload["line_endings"])),
            ]
        )
        sections.append(
            "<h2>待交付纯文本正文（不可信数据）</h2>"
            + render_pre_text(str(payload["text"]))
        )
    else:
        meta_rows.extend(
            [
                ("结果是否截断", "是" if payload["truncated"] else "否"),
                ("上游是否截断", "是" if payload["source_truncated"] else "否"),
                ("同名冲突项", "、".join(payload["duplicate_names"]) or "无"),
            ]
        )
        if "search_mode" in payload:
            meta_rows.append(("搜索模式", str(payload["search_mode"])))
            meta_rows.append(
                ("全文检索启用", "是" if payload["full_text_active"] else "否")
            )
        rows_html = []
        for item in payload["items"]:
            size_text = "" if item["size"] is None else str(item["size"])
            mod_text = "" if item["modified"] is None else str(item["modified"])
            rows_html.append(
                "<tr>"
                f"<td>{esc(str(item['path']))}</td>"
                f"<td>{esc(str(item['name']))}</td>"
                f"<td>{'目录' if item['is_dir'] else '文件'}</td>"
                f"<td>{esc(str(item['type']))}</td>"
                f"<td>{esc(size_text)}</td>"
                f"<td>{esc(mod_text)}</td>"
                "</tr>"
            )
        sections.append(
            "<h2>待交付路径清单</h2>"
            "<table><thead><tr>"
            "<th>路径</th><th>名称</th><th>类别</th><th>类型</th><th>大小</th><th>修改时间</th>"
            "</tr></thead><tbody>"
            + "".join(rows_html)
            + "</tbody></table>"
        )

    meta_html = "".join(
        f"<tr><th>{esc(label)}</th><td><code>{esc(val)}</code></td></tr>"
        for label, val in meta_rows
    )
    return (
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        "<title>确认向 AI 客户端交付 Nextcloud 内容</title></head><body>"
        "<h1>确认向 AI 客户端交付以下内容</h1>"
        "<p>确认后，以下精确载荷将在读取完成起 300 秒内可供当前专用只读客户端取回；"
        "拒绝或关闭页面则正文永不入库。</p>"
        f"<table><tbody>{meta_html}</tbody></table>"
        f"{''.join(sections)}"
        f'<form method="post" action="{esc(action_url, quote=True)}">'
        f'<input type="hidden" name="csrf_token" value="{esc(csrf_token, quote=True)}">'
        '<button type="submit" name="action" value="approve">确认交付给客户端</button> '
        '<button type="submit" name="action" value="decline">拒绝并丢弃</button>'
        "</form></body></html>"
    )


class PendingConsentStore:
    """Bounded single-process store for staged payloads awaiting user consent."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_PENDING_CONSENT_MAX_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
        utc_now: Callable[[], datetime] | None = None,
    ) -> None:
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self._max_entries = max_entries
        self._clock = clock
        self._utc_now = utc_now or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _StoredConsent] = OrderedDict()

    def _now_pair(
        self, now_utc: datetime | None
    ) -> tuple[datetime, float]:
        wall = _aware(now_utc) if now_utc is not None else _aware(self._utc_now())
        return wall, self._clock()

    def _is_expired(
        self, stored: _StoredConsent, *, wall: datetime, mono: float
    ) -> bool:
        return wall >= stored.expires_at_utc or mono >= stored.expires_at_mono

    def _purge_locked(self, *, wall: datetime, mono: float) -> int:
        removed = 0
        for hid, stored in list(self._entries.items()):
            if self._is_expired(stored, wall=wall, mono=mono):
                del self._entries[hid]
                removed += 1
        return removed

    def put(
        self,
        entry: PendingConsentEntry,
        *,
        expires_at_utc: datetime,
        now_utc: datetime | None = None,
    ) -> tuple[str, str] | None:
        """Stage ``entry`` until exact UTC ``expires_at_utc``.

        Returns ``None`` if already expired, raises ``PendingConsentStoreFull``
        without evicting existing entries when at capacity or duplicate key.
        """
        deadline = _aware(expires_at_utc)
        with self._lock:
            wall, mono = self._now_pair(now_utc)
            self._purge_locked(wall=wall, mono=mono)
            if wall >= deadline:
                return None
            if (
                entry.handoff_id in self._entries
                or len(self._entries) >= self._max_entries
            ):
                raise PendingConsentStoreFull("pending consent store is full")
            remaining = (deadline - wall).total_seconds()
            session_id = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(32)
            self._entries[entry.handoff_id] = _StoredConsent(
                entry=entry,
                session_id=session_id,
                csrf_token=csrf_token,
                expires_at_utc=deadline,
                expires_at_mono=mono + remaining,
            )
            return session_id, csrf_token

    def peek(
        self,
        *,
        handoff_id: str,
        session_id: str | None,
        now_utc: datetime | None = None,
    ) -> tuple[PendingConsentEntry, str] | None:
        """Non-consuming preview lookup; forged cookies never evict valid entries."""
        if not session_id:
            return None
        with self._lock:
            wall, mono = self._now_pair(now_utc)
            stored = self._entries.get(handoff_id)
            if stored is None:
                return None
            if self._is_expired(stored, wall=wall, mono=mono):
                del self._entries[handoff_id]
                return None
            if not hmac.compare_digest(
                session_id.encode("utf-8"), stored.session_id.encode("utf-8")
            ):
                return None
            return stored.entry, stored.csrf_token

    def consume(
        self,
        *,
        handoff_id: str,
        session_id: str | None,
        csrf_token: str | None,
        now_utc: datetime | None = None,
    ) -> ConsumeResult:
        """Atomically consume once; forged cookies never evict, bad CSRF destroys."""
        with self._lock:
            wall, mono = self._now_pair(now_utc)
            stored = self._entries.get(handoff_id)
            if stored is None:
                return ConsumeResult(None, "consent_expired")
            if self._is_expired(stored, wall=wall, mono=mono):
                del self._entries[handoff_id]
                return ConsumeResult(None, "consent_expired")
            if not session_id or not hmac.compare_digest(
                session_id.encode("utf-8"), stored.session_id.encode("utf-8")
            ):
                return ConsumeResult(None, "consent_expired")
            if not csrf_token or not hmac.compare_digest(
                csrf_token.encode("utf-8"), stored.csrf_token.encode("utf-8")
            ):
                del self._entries[handoff_id]
                return ConsumeResult(None, "csrf_invalid")
            del self._entries[handoff_id]
            return ConsumeResult(stored.entry, None)

    def purge_expired(self, *, now_utc: datetime | None = None) -> int:
        with self._lock:
            wall, mono = self._now_pair(now_utc)
            return self._purge_locked(wall=wall, mono=mono)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)
