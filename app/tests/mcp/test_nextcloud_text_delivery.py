"""Unit & PG17 round-trip tests for ``app.integrations.nextcloud_b2.text_delivery`` (#245)."""

from __future__ import annotations

import hashlib
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.integrations.nextcloud import ToolCallOutcome
from app.integrations.nextcloud_b2.text_delivery import (
    MAX_CANONICAL_PAYLOAD_BYTES,
    MAX_DUPLICATE_NAMES,
    MAX_ITEMS,
    MAX_TEXT_BYTES,
    PendingConsentEntry,
    PendingConsentStore,
    PendingConsentStoreFull,
    build_delivery_payload,
    canonical_delivery_json,
    render_consent_preview_html,
    render_pre_text,
)
from app.plans.models import REFUSED_REASON_CODES
from app.tests.api.conftest import engine  # noqa: F401 - fixture

NOW = datetime(2027, 1, 2, 12, 0, 0, tzinfo=UTC)
REFUSED_SET = frozenset(REFUSED_REASON_CODES)


def _read_outcome(
    body: str,
    meta: dict[str, Any] | str | None = None,
    *,
    blocks: list[dict[str, Any]] | None = None,
) -> ToolCallOutcome:
    if blocks is not None:
        return ToolCallOutcome(is_error=False, content=tuple(blocks))
    if meta is None:
        meta = {
            "path": "/docs/report.txt",
            "size": len(body.encode("utf-8")),
            "mime": "text/plain; charset=utf-8",
            "etag": "ignored-etag",
            "access": {"canRead": True},
        }
    meta_text = meta if isinstance(meta, str) else json.dumps(meta, ensure_ascii=False)
    return ToolCallOutcome(
        is_error=False,
        content=(
            {"type": "text", "text": body},
            {"type": "text", "text": meta_text},
        ),
    )


def _list_outcome(rows: Any) -> ToolCallOutcome:
    return ToolCallOutcome(
        is_error=False, content=({"type": "text", "text": json.dumps(rows)},)
    )


class _PreExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_pre = False
        self.chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "pre":
            self.in_pre = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "pre":
            self.in_pre = False

    def handle_data(self, data: str) -> None:
        if self.in_pre:
            self.chunks.append(data)

    def dom_text(self) -> str:
        raw = "".join(self.chunks)
        return raw[1:] if raw.startswith("\n") else raw


def test_canonical_delivery_json_rejects_float_and_is_deterministic() -> None:
    a = canonical_delivery_json({"b": 1, "a": "中文", "c": True, "d": None})
    b = canonical_delivery_json({"d": None, "c": True, "a": "中文", "b": 1})
    assert a == b
    assert a == '{"a":"中文","b":1,"c":true,"d":null}'.encode("utf-8")
    with pytest.raises(ValueError):
        canonical_delivery_json({"bad": 1.5})


def test_files_read_happy_path_and_excludes_etag_access() -> None:
    text_body = "决定：推进 MVP\r\n负责人：测试员\r\n截止：2027-01-10\r\n"
    res = build_delivery_payload(
        "files_read",
        _read_outcome(text_body),
        requested_arguments={"path": "/docs/report.txt"},
        retrieved_at=NOW,
    )
    assert res.ok is True
    assert res.payload is not None and res.canonical_bytes is not None
    assert "etag" not in res.payload
    assert "access" not in res.payload
    assert res.payload["service"] == "nextcloud_mcp"
    assert res.payload["path"] == "/docs/report.txt"
    assert res.payload["mime"] == "text/plain; charset=utf-8"
    assert res.payload["line_endings"] == "CRLF"
    assert res.payload["content_is_untrusted_data"] is True
    assert res.payload["delivered_text_bytes"] == len(text_body.encode("utf-8"))
    assert (
        res.payload["delivered_text_sha256"]
        == hashlib.sha256(text_body.encode("utf-8")).hexdigest()
    )
    assert res.payload["text"] == text_body
    assert res.canonical_sha256 == hashlib.sha256(res.canonical_bytes).hexdigest()


@pytest.mark.parametrize(
    ("outcome", "req_path", "expected_code"),
    [
        (
            _read_outcome("", blocks=[{"type": "text", "text": "only-one"}]),
            "/docs/report.txt",
            "unsupported_content_shape",
        ),
        (
            _read_outcome(
                "ok",
                meta='{"path":"/docs/report.txt","path":"/docs/report.txt","size":2,"mime":"text/plain"}',
            ),
            "/docs/report.txt",
            "invalid_metadata_json",
        ),
        (
            _read_outcome("ok", meta='{"path":"/docs/report.txt","size":NaN,"mime":"text/plain"}'),
            "/docs/report.txt",
            "invalid_metadata_json",
        ),
        (
            _read_outcome("ok", meta='{"path":"/docs/report.txt","size":Infinity,"mime":"text/plain"}'),
            "/docs/report.txt",
            "invalid_metadata_json",
        ),
        (
            _read_outcome(
                "ok",
                meta={"path": "/docs/report.txt", "size": 2, "mime": "text/plain", "text_layer": False},
            ),
            "/docs/report.txt",
            "text_layer_missing",
        ),
        (
            _read_outcome(
                "ok",
                meta={"path": "/docs/report.txt", "size": 2, "mime": "text/plain", "notice": "no text"},
            ),
            "/docs/report.txt",
            "text_layer_missing",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs/report.txt", "size": 2, "mime": "application/pdf"}),
            "/docs/report.txt",
            "unsupported_mime",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs/report.txt", "size": 2, "mime": "text/plain; charset=latin-1"}),
            "/docs/report.txt",
            "unsupported_mime",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs/report.txt", "size": 2, "mime": "text/plain; foo=bar"}),
            "/docs/report.txt",
            "unsupported_mime",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs/../report.txt", "size": 2, "mime": "text/plain"}),
            "/docs/../report.txt",
            "invalid_path",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs//report.txt", "size": 2, "mime": "text/plain"}),
            "/docs//report.txt",
            "invalid_path",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs\\report.txt", "size": 2, "mime": "text/plain"}),
            "/docs\\report.txt",
            "invalid_path",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs/r\u202e.txt", "size": 2, "mime": "text/plain"}),
            "/docs/r\u202e.txt",
            "invalid_path",
        ),
        (
            _read_outcome("ok", meta={"path": "/" + "a" * 520 + ".txt", "size": 2, "mime": "text/plain"}),
            "/" + "a" * 520 + ".txt",
            "invalid_path",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs/report.md", "size": 2, "mime": "text/plain"}),
            "/docs/report.md",
            "unsupported_extension",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs/other.txt", "size": 2, "mime": "text/plain"}),
            "/docs/report.txt",
            "path_mismatch",
        ),
        (
            _read_outcome("ok", meta={"path": "/docs/report.txt", "size": MAX_TEXT_BYTES + 1, "mime": "text/plain"}),
            "/docs/report.txt",
            "file_too_large",
        ),
        (
            _read_outcome("bad\x00nul"),
            "/docs/report.txt",
            "text_invalid_control",
        ),
        (
            _read_outcome("bad\rstandalone"),
            "/docs/report.txt",
            "text_invalid_control",
        ),
        (
            _read_outcome("bad\r"),
            "/docs/report.txt",
            "text_invalid_control",
        ),
        (
            _read_outcome("bad\u202ebidi"),
            "/docs/report.txt",
            "text_invalid_control",
        ),
        (
            _read_outcome("bad\u200bzwsp"),
            "/docs/report.txt",
            "text_invalid_control",
        ),
        (
            _read_outcome("bad\ud800surr", meta={"path": "/docs/report.txt", "size": 8, "mime": "text/plain"}),
            "/docs/report.txt",
            "text_invalid_control",
        ),
        (
            _read_outcome("x" * (MAX_TEXT_BYTES + 1), meta={"path": "/docs/report.txt", "size": 1, "mime": "text/plain"}),
            "/docs/report.txt",
            "text_too_large",
        ),
    ],
)
def test_files_read_refusal_codes(
    outcome: ToolCallOutcome, req_path: str, expected_code: str
) -> None:
    assert expected_code in REFUSED_SET
    res = build_delivery_payload(
        "files_read",
        outcome,
        requested_arguments={"path": req_path},
        retrieved_at=NOW,
    )
    assert res.ok is False
    assert res.reason_code == expected_code
    assert res.payload is None


def test_files_read_escape_dense_payload_too_large() -> None:
    # Each quote char expands to '\"' (2 bytes) in JSON; 25,000 quotes <= 32 KiB
    # UTF-8 text but canonical JSON stays under 64 KiB.
    # For > 64 KiB canonical JSON, use control-free chars that expand to 6 bytes?
    # JSON only escapes '"' and '\\' (2 bytes each) under ensure_ascii=False,
    # so test exact boundary via MAX_CANONICAL_PAYLOAD_BYTES directly.
    quotes = '"' * MAX_TEXT_BYTES
    res = build_delivery_payload(
        "files_read",
        _read_outcome(quotes, meta={"path": "/docs/report.txt", "size": MAX_TEXT_BYTES, "mime": "text/plain"}),
        requested_arguments={"path": "/docs/report.txt"},
        retrieved_at=NOW,
    )
    assert res.ok is False
    assert res.reason_code == "payload_too_large"


def test_files_list_and_search_duplicates_truncation_and_exclusions() -> None:
    rows = [
        {
            "name": "Report.txt",
            "path": "/a/Report.txt",
            "isDir": False,
            "size": 12,
            "mtime": "Fri, 01 Jan 2027 08:00:00 GMT",
            "contentType": "text/plain",
            "access": {"secret": True},
            "etag": "drop-me",
            "excerpts": ["drop-excerpt"],
        },
        {
            "name": "report.txt",
            "path": "/b/report.txt",
            "isDir": False,
            "size": 24,
            "mtime": "2027-01-01T09:00:00Z",
            "contentType": "text/plain",
        },
    ]
    for i in range(MAX_ITEMS + 5):
        dup = f"dup_{i % (MAX_DUPLICATE_NAMES + 5)}.txt"
        rows.append(
            {
                "name": dup,
                "path": f"/d{i}/{dup}",
                "isDir": False,
                "size": i,
                "contentType": "text/plain",
            }
        )
    res = build_delivery_payload(
        "files_search",
        _list_outcome(
            {
                "search_mode": "name_only",
                "full_text_active": False,
                "notice": "drop-notice",
                "files": rows,
                "truncated": True,
            }
        ),
        requested_arguments={"query": "report"},
        retrieved_at=NOW,
    )
    assert res.ok is True and res.payload is not None
    raw = res.canonical_bytes.decode("utf-8")
    assert "drop-me" not in raw
    assert "drop-excerpt" not in raw
    assert "drop-notice" not in raw
    assert len(res.payload["items"]) == MAX_ITEMS
    assert res.payload["truncated"] is True
    assert res.payload["source_truncated"] is True
    assert "Report.txt" in res.payload["duplicate_names"]
    assert "report.txt" in res.payload["duplicate_names"]
    assert len(res.payload["duplicate_names"]) <= MAX_DUPLICATE_NAMES
    assert set(res.payload["items"][0].keys()) == {
        "path",
        "name",
        "is_dir",
        "type",
        "size",
        "modified",
    }

    bad_item = build_delivery_payload(
        "files_list",
        _list_outcome([{"name": "bad\nname", "path": "/a", "isDir": False}]),
        requested_arguments={"path": "/"},
        retrieved_at=NOW,
    )
    assert bad_item.ok is False and bad_item.reason_code == "invalid_string_value"


def test_html_pre_preserves_leading_newline_crlf_cjk_and_escapes() -> None:
    sample = "\n第一行\r\n第二行\n<script>alert('x&\"')</script>\r\n"
    rendered = render_pre_text(sample)
    assert rendered.startswith("<pre>\n")
    assert "<script>" not in rendered
    assert "&#13;" in rendered
    parser = _PreExtractor()
    parser.feed(rendered)
    assert parser.dom_text() == sample

    entry = PendingConsentEntry(
        handoff_id="rdh_abcd1234",
        payload_kind="files_read",
        payload={
            "service": "nextcloud_mcp",
            "path": "/docs/report.txt",
            "mime": "text/plain",
            "upstream_reported_size": len(sample.encode("utf-8")),
            "delivered_text_bytes": len(sample.encode("utf-8")),
            "delivered_text_sha256": hashlib.sha256(sample.encode("utf-8")).hexdigest(),
            "line_endings": "mixed",
            "retrieved_at": "2027-01-02T12:00:00Z",
            "content_is_untrusted_data": True,
            "text": sample,
        },
        content_bytes=123,
        canonical_sha256="a" * 64,
        settled_at=NOW,
        consent_expires_at=NOW + timedelta(seconds=120),
    )
    page = render_consent_preview_html(
        entry, csrf_token="tok-123", action_url="/aweb/nextcloud/reads/rdh_abcd1234/consent"
    )
    assert "<script>" not in page
    assert 'value="approve"' in page
    assert 'value="decline"' in page
    assert 'value="tok-123"' in page


def test_pending_consent_store_deadlines_capacity_csrf_and_concurrency() -> None:
    mono = [100.0]
    wall = [NOW]
    store = PendingConsentStore(
        max_entries=2,
        clock=lambda: mono[0],
        utc_now=lambda: wall[0],
    )

    def _entry(hid: str) -> PendingConsentEntry:
        return PendingConsentEntry(
            handoff_id=hid,
            payload_kind="files_read",
            payload={"text": "ok"},
            content_bytes=13,
            canonical_sha256="b" * 64,
            settled_at=NOW,
            consent_expires_at=NOW + timedelta(seconds=120),
        )

    # Already expired at enqueue -> None.
    assert (
        store.put(_entry("rdh_expired01"), expires_at_utc=NOW) is None
    )
    assert len(store) == 0

    sid1, csrf1 = store.put(
        _entry("rdh_entry0001"), expires_at_utc=NOW + timedelta(seconds=120)
    )
    sid2, csrf2 = store.put(
        _entry("rdh_entry0002"), expires_at_utc=NOW + timedelta(seconds=120)
    )
    # Full -> raises without evicting existing entries.
    with pytest.raises(PendingConsentStoreFull):
        store.put(_entry("rdh_entry0003"), expires_at_utc=NOW + timedelta(seconds=120))
    assert len(store) == 2

    # Forged cookie does NOT evict legitimate entry.
    forged = store.consume(
        handoff_id="rdh_entry0001", session_id="wrong", csrf_token=csrf1
    )
    assert forged.entry is None and forged.error_code == "consent_expired"
    assert store.peek(handoff_id="rdh_entry0001", session_id=sid1) is not None

    # Wrong CSRF with valid cookie DOES destroy entry fail-closed.
    bad_csrf = store.consume(
        handoff_id="rdh_entry0001", session_id=sid1, csrf_token="wrong-csrf"
    )
    assert bad_csrf.entry is None and bad_csrf.error_code == "csrf_invalid"
    assert len(store) == 1

    # Wall clock rollback does NOT extend TTL because monotonic clock expired.
    wall[0] = NOW - timedelta(hours=5)
    mono[0] += 120.0
    assert store.peek(handoff_id="rdh_entry0002", session_id=sid2) is None
    assert len(store) == 0

    # Concurrent double-consume: exactly one succeeds.
    wall[0] = NOW
    mono[0] = 100.0
    sid3, csrf3 = store.put(
        _entry("rdh_entry0004"), expires_at_utc=NOW + timedelta(seconds=120)
    )
    barrier = threading.Barrier(4)

    def attempt() -> str:
        barrier.wait()
        res = store.consume(
            handoff_id="rdh_entry0004", session_id=sid3, csrf_token=csrf3
        )
        return "ok" if res.entry is not None else str(res.error_code)

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(lambda _: attempt(), range(4)))
    assert outcomes.count("ok") == 1
    assert outcomes.count("consent_expired") == 3

    store.put(_entry("rdh_entry0005"), expires_at_utc=NOW + timedelta(seconds=10))
    wall[0] = NOW + timedelta(seconds=11)
    assert store.purge_expired() == 1
    store.clear()
    assert len(store) == 0


def test_pg17_jsonb_roundtrip_and_80kib_margin(engine: Engine) -> None:  # noqa: F811
    cases: list[tuple[str, ToolCallOutcome, dict[str, Any]]] = [
        (
            "files_read",
            _read_outcome("A" * MAX_TEXT_BYTES, meta={"path": "/a.txt", "size": MAX_TEXT_BYTES, "mime": "text/plain"}),
            {"path": "/a.txt"},
        ),
        (
            "files_read",
            _read_outcome(
                "\n中文第一行\r\n" + ('"' * 10000) + "\r\n末尾\n",
                meta={"path": "/cjk.txt", "size": 10050, "mime": "text/plain; charset=utf-8"},
            ),
            {"path": "/cjk.txt"},
        ),
        (
            "files_list",
            _list_outcome(
                [
                    {
                        "name": f"n{i % 15}_" + ("x" * 200) + ".txt",
                        "path": f"/d/{i}/" + ("x" * 200) + ".txt",
                        "isDir": False,
                        "size": i,
                        "contentType": "text/plain",
                    }
                    for i in range(MAX_ITEMS)
                ]
            ),
            {"path": "/"},
        ),
    ]
    with engine.connect() as conn:
        for tool_name, outcome, args in cases:
            built = build_delivery_payload(
                tool_name, outcome, requested_arguments=args, retrieved_at=NOW
            )
            assert built.ok is True
            assert built.payload is not None and built.canonical_bytes is not None
            assert len(built.canonical_bytes) <= MAX_CANONICAL_PAYLOAD_BYTES
            raw_json = built.canonical_bytes.decode("utf-8")
            roundtripped, pg_bytes = conn.execute(
                text(
                    "SELECT CAST(:p AS jsonb), octet_length(CAST(:p AS jsonb)::text)"
                ),
                {"p": raw_json},
            ).one()
            assert pg_bytes <= 81_920
            assert canonical_delivery_json(roundtripped) == built.canonical_bytes
            if tool_name == "files_read":
                assert roundtripped["text"].encode("utf-8") == built.payload[
                    "text"
                ].encode("utf-8")
