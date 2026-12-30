"""Pure unit tests for the P5-1 natural-language routing analyzer.

No database, no network: model clients are in-process doubles. The suite
covers the export surface, strict outbound payload safety, deterministic
action selection, strict untrusted-output parsing, ambiguity rejection,
required-field checks, timeout bounding, and safe degradation paths.
"""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from app.analyzer import (
    DEFAULT_TIMEOUT_SECONDS,
    Analyzer,
    Capability,
    INTENT_TERMS,
    RoutingProposal,
    build_routing_payload,
    extract_intent_terms,
    is_sensitive_field_name,
    redact_sensitive_field_names,
)
from app.analyzer import routing


class _RecordingClient:
    """In-process model double that records every payload it receives."""

    def __init__(
        self,
        output: Any = None,
        *,
        delay: float = 0.0,
        error: Exception | None = None,
    ) -> None:
        self.output = output
        self.delay = delay
        self.error = error
        self.payloads: list[dict[str, Any]] = []
        self.timeouts: list[float] = []

    def complete(
        self, payload: dict[str, Any], *, timeout_seconds: float
    ) -> dict[str, Any]:
        self.payloads.append(payload)
        self.timeouts.append(timeout_seconds)
        if self.delay:
            time.sleep(self.delay)
        if self.error is not None:
            raise self.error
        assert isinstance(self.output, dict), "set output for this client"
        return self.output


class _OpaqueClient:
    """Client shape violations the analyzer must reject."""

    def __init__(self, kind: str) -> None:
        self._kind = kind

    def complete(  # pragma: no cover - exercised via kind switch below
        self, payload: dict[str, Any], *, timeout_seconds: float
    ) -> dict[str, Any]:
        raise AssertionError("should not be called")


_ARCHIVE = Capability(
    action_id="archive_invoice",
    required_fields=("file_ref",),
    allowed_fields=("file_ref", "directory"),
)
_FINANCE = Capability(
    action_id="create_expense_draft",
    required_fields=("amount", "invoice_ref"),
    allowed_fields=("amount", "invoice_ref", "memo"),
)
_CAPABILITIES = (_ARCHIVE, _FINANCE)
_FIELDS: dict[str, Any] = {
    "file_ref": "doc-1",
    "amount": "12.50",
    "invoice_ref": "INV-1",
}


def _propose(client: Any, *, text: str = "请归档这张发票") -> RoutingProposal | None:
    analyzer = Analyzer(client, timeout_seconds=2.0)
    return analyzer.propose(text=text, capabilities=_CAPABILITIES, fields=_FIELDS)


class TestSurface:
    def test_exports_public_names(self) -> None:
        assert Analyzer is not None
        assert Capability is not None
        assert RoutingProposal is not None
        assert DEFAULT_TIMEOUT_SECONDS > 0

    def test_capability_shape_is_frozen_and_validated(self) -> None:
        capability = Capability(
            action_id="a",
            required_fields=("x",),
            allowed_fields=("x", "y"),
        )
        with pytest.raises(Exception):
            capability.action_id = "b"  # type: ignore[misc]
        with pytest.raises(ValueError):
            Capability(
                action_id="",
                required_fields=("x",),
                allowed_fields=("x",),
            )
        with pytest.raises(ValueError):
            # required_fields outside allowed_fields is invalid configuration.
            Capability(
                action_id="a",
                required_fields=("z",),
                allowed_fields=("x",),
            )

    def test_proposal_carries_only_action_id(self) -> None:
        proposal = RoutingProposal(action_id="archive_invoice")
        assert proposal.action_id == "archive_invoice"
        with pytest.raises(ValueError):
            RoutingProposal(action_id="")


class TestOutboundSafety:
    def test_payload_never_contains_raw_text_or_field_values(self) -> None:
        client = _RecordingClient(output={"action_id": "archive_invoice"})
        text = "password=hunter2 请把 secret-token.doc 归档，金额 99999 元"
        fields = {
            "file_ref": "hunter2-secret.doc",
            "amount": "99999",
            "invoice_ref": "INV-SECRET-1",
        }
        analyzer = Analyzer(client, timeout_seconds=2.0)
        proposal = analyzer.propose(
            text=text, capabilities=_CAPABILITIES, fields=fields
        )
        assert proposal is not None
        assert len(client.payloads) == 1
        serialized = json.dumps(client.payloads[0], ensure_ascii=False)
        for forbidden in (
            "password",
            "hunter2",
            "secret",
            "99999",
            "INV-SECRET-1",
            "请把",
            "金额",
        ):
            assert forbidden not in serialized

    def test_payload_is_only_whitelist_terms_and_minimal_projection(self) -> None:
        payload = build_routing_payload(
            "请归档发票 archive this invoice", _CAPABILITIES
        )
        assert payload["schema"] == "agentmgr.analyzer.routing/1"
        assert payload["intent_terms"] == ["archive", "invoice", "发票", "归档"]
        assert payload["capabilities"] == [
            {
                "action_id": "archive_invoice",
                "required_fields": ["file_ref"],
                "allowed_fields": ["file_ref", "directory"],
            },
            {
                "action_id": "create_expense_draft",
                "required_fields": ["amount", "invoice_ref"],
                "allowed_fields": ["amount", "invoice_ref", "memo"],
            },
        ]
        assert set(payload) == {
            "schema",
            "task",
            "intent_terms",
            "capabilities",
            "output_contract",
        }

    def test_intent_extraction_is_word_bounded_and_whitelist_only(self) -> None:
        # ASCII terms need boundaries: "already" must not yield "read".
        terms = extract_intent_terms("I already got the invoice archive note")
        assert "read" not in terms
        assert {"already", "note"}.isdisjoint(terms)
        assert "archive" in terms
        assert "invoice" in terms
        # CJK terms match as substrings and only whitelist items come back.
        zh = extract_intent_terms("烦请归档本月发票并创建报销草稿")
        assert set(zh) == {"归档", "发票", "创建", "草稿", "报销"}
        assert len(extract_intent_terms("%%%@@@###")) == 0
        assert set(extract_intent_terms("x" * 50)) == set()
        assert len(INTENT_TERMS) > 20

    def test_no_intent_signal_skips_model_call(self) -> None:
        client = _RecordingClient(output={"action_id": "archive_invoice"})
        analyzer = Analyzer(client, timeout_seconds=2.0)
        result = analyzer.propose(
            text="qqq www eee", capabilities=_CAPABILITIES, fields=_FIELDS
        )
        assert result is None
        assert client.payloads == []


class TestSelection:
    def test_selects_exact_single_action(self) -> None:
        client = _RecordingClient(output={"action_id": "archive_invoice"})
        proposal = _propose(client)
        assert proposal == RoutingProposal(action_id="archive_invoice")
        assert client.timeouts == [2.0]

    def test_selects_action_from_single_candidate_without_action_id(self) -> None:
        client = _RecordingClient(output={"candidates": ["create_expense_draft"]})
        analyzer = Analyzer(client, timeout_seconds=2.0)
        proposal = analyzer.propose(
            text="创建报销草稿",
            capabilities=_CAPABILITIES,
            fields={"amount": "1", "invoice_ref": "INV-2"},
        )
        assert proposal == RoutingProposal(action_id="create_expense_draft")

    def test_summary_is_accepted_but_not_carried(self) -> None:
        client = _RecordingClient(
            output={"action_id": "archive_invoice", "summary": "归档发票"}
        )
        assert _propose(client) == RoutingProposal(action_id="archive_invoice")

    def test_missing_required_fields_degrades(self) -> None:
        client = _RecordingClient(output={"action_id": "create_expense_draft"})
        analyzer = Analyzer(client, timeout_seconds=2.0)
        proposal = analyzer.propose(
            text="创建报销草稿",
            capabilities=_CAPABILITIES,
            fields={"amount": "1"},  # invoice_ref missing
        )
        assert proposal is None


class TestStrictOutputParsing:
    def test_missing_fields_answer_degrades(self) -> None:
        client = _RecordingClient(
            output={"action_id": "archive_invoice", "missing_fields": ["file_ref"]},
        )
        assert _propose(client) is None

    def test_conflicting_candidates_are_rejected(self) -> None:
        ambiguous = _RecordingClient(
            output={"candidates": ["archive_invoice", "create_expense_draft"]},
        )
        assert _propose(ambiguous) is None
        contradictory = _RecordingClient(
            output={
                "action_id": "archive_invoice",
                "candidates": ["create_expense_draft"],
            },
        )
        assert _propose(contradictory) is None

    def test_unknown_or_non_string_action_rejected(self) -> None:
        assert _propose(_RecordingClient(output={"action_id": "ghost_action"})) is None
        assert _propose(_RecordingClient(output={"action_id": ""})) is None
        assert _propose(_RecordingClient(output={"action_id": 42})) is None
        assert _propose(_RecordingClient(output={"candidates": [42]})) is None
        assert _propose(_RecordingClient(output={"candidates": []})) is None
        assert _propose(
            _RecordingClient(output={"candidates": ["ghost"] * 2}),
        ) is None

    def test_unknown_keys_are_rejected(self) -> None:
        output = {"action_id": "archive_invoice", "args": {"amount": "1"}}
        assert _propose(_RecordingClient(output=output)) is None
        assert _propose(
            _RecordingClient(output={"action": "archive_invoice"}),
        ) is None

    def test_summary_bounds_and_type(self) -> None:
        long = "x" * 201
        assert _propose(
            _RecordingClient(output={"action_id": "archive_invoice", "summary": long}),
        ) is None
        assert _propose(
            _RecordingClient(output={"action_id": "archive_invoice", "summary": 5}),
        ) is None
        ok = "x" * 200
        assert _propose(
            _RecordingClient(output={"action_id": "archive_invoice", "summary": ok}),
        ) is not None

    def test_non_dict_outputs_rejected(self) -> None:
        for bad in ("ok", ["archive_invoice"], None, 7):
            assert _propose(_RecordingClient(output=bad)) is None

    def test_duplicate_capability_ids_are_ambiguous_config(self) -> None:
        client = _RecordingClient(output={"action_id": "archive_invoice"})
        analyzer = Analyzer(client, timeout_seconds=2.0)
        proposal = analyzer.propose(
            text="请归档",
            capabilities=(_ARCHIVE, _ARCHIVE),
            fields=_FIELDS,
        )
        assert proposal is None
        assert client.payloads == []


class TestDegradation:
    def test_unconfigured_client_is_unavailable(self) -> None:
        analyzer = Analyzer(None, timeout_seconds=1.0)
        assert analyzer.propose(
            text="请归档发票", capabilities=_CAPABILITIES, fields=_FIELDS
        ) is None

    def test_client_without_complete_callable_is_unavailable(self) -> None:
        analyzer = Analyzer(_OpaqueClient("no-complete"), timeout_seconds=1.0)
        assert analyzer.propose(
            text="请归档发票", capabilities=_CAPABILITIES, fields=_FIELDS
        ) is None

    def test_malformed_inputs_degrade_without_model_call(self) -> None:
        client = _RecordingClient(output={"action_id": "archive_invoice"})
        analyzer = Analyzer(client, timeout_seconds=2.0)
        base = dict(text="请归档", capabilities=_CAPABILITIES, fields=_FIELDS)
        assert analyzer.propose(**{**base, "text": ""}) is None
        assert analyzer.propose(**{**base, "text": None}) is None  # type: ignore[arg-type]
        assert analyzer.propose(**{**base, "text": "x" * 20_001}) is None
        assert analyzer.propose(**{**base, "capabilities": ()}) is None
        assert analyzer.propose(**{**base, "fields": None}) is None  # type: ignore[arg-type]
        assert analyzer.propose(**{**base, "capabilities": ["a"]}) is None  # type: ignore[arg-type]
        assert client.payloads == []

    def test_client_exception_degrades(self) -> None:
        client = _RecordingClient(error=RuntimeError("boom"))
        assert _propose(client) is None
        assert len(client.payloads) == 1

    def test_timeout_bounds_the_call_and_discards_late_result(self) -> None:
        client = _RecordingClient(
            output={"action_id": "archive_invoice"}, delay=1.0,
        )
        analyzer = Analyzer(client, timeout_seconds=0.15)
        started = time.monotonic()
        proposal = analyzer.propose(
            text="请归档发票", capabilities=_CAPABILITIES, fields=_FIELDS
        )
        elapsed = time.monotonic() - started
        assert proposal is None
        assert elapsed < 0.9
        assert len(client.payloads) == 1

    def test_invalid_timeout_configuration_rejected(self) -> None:
        for bad in (0, -1.0, float("nan"), float("inf")):
            with pytest.raises(ValueError):
                Analyzer(_RecordingClient(), timeout_seconds=bad)


class TestBoundedModelPool:
    def test_shared_pool_is_bounded_daemonic_and_reused(self) -> None:
        client = _RecordingClient(output={"action_id": "archive_invoice"})
        analyzer = Analyzer(client, timeout_seconds=2.0)
        for _ in range(5):
            proposal = analyzer.propose(
                text="\u8bf7\u5f52\u6863\u53d1\u7968",
                capabilities=_CAPABILITIES,
                fields=_FIELDS,
            )
            assert proposal is not None
        pool = routing._shared_pool()
        threads = pool.worker_threads
        assert 1 <= len(threads) <= routing._POOL_MAX_WORKERS <= 8
        assert routing._POOL_MAX_QUEUED_CALLS >= routing._POOL_MAX_WORKERS
        assert all(thread.daemon for thread in threads)
        assert len(client.payloads) == 5

    def test_saturation_rejects_promptly_without_model_call(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # In-flight capacity = workers + queue slots = 1 + 1 = 2.
        tiny = routing._BoundedWorkerPool(max_workers=1, max_queued=1)
        monkeypatch.setattr(routing, "_SHARED_POOL", tiny)
        client = _RecordingClient(
            output={"action_id": "archive_invoice"}, delay=2.0,
        )
        analyzer = Analyzer(client, timeout_seconds=0.1)
        # Call 1 occupies the only worker; call 2 fills the only queue slot.
        assert analyzer.propose(
            text="\u8bf7\u5f52\u6863", capabilities=_CAPABILITIES, fields=_FIELDS,
        ) is None
        assert analyzer.propose(
            text="\u8bf7\u5f52\u6863", capabilities=_CAPABILITIES, fields=_FIELDS,
        ) is None
        started = time.monotonic()
        third = analyzer.propose(
            text="\u8bf7\u5f52\u6863", capabilities=_CAPABILITIES, fields=_FIELDS,
        )
        elapsed = time.monotonic() - started
        assert third is None
        assert elapsed < 0.05
        # Only the running call ever reached the model client; the queued
        # call has not been invoked yet and the rejected call never will.
        assert len(client.payloads) == 1

    def test_saturation_bounds_are_configured_sane(self) -> None:
        with pytest.raises(ValueError):
            routing._BoundedWorkerPool(max_workers=0, max_queued=1)
        with pytest.raises(ValueError):
            routing._BoundedWorkerPool(max_workers=1, max_queued=0)


class TestTrustedIdentifierProjection:
    def test_sensitive_field_names_never_leave_the_process(self) -> None:
        sensitive = Capability(
            action_id="archive_invoice",
            required_fields=("access_token",),
            allowed_fields=("access_token", "client_secret", "directory"),
        )
        payload = build_routing_payload("\u8bf7\u5f52\u6863\u53d1\u7968", (sensitive,))
        projected = payload["capabilities"][0]
        assert projected["required_fields"] == []
        assert projected["allowed_fields"] == ["directory"]
        serialized = json.dumps(payload)
        assert "token" not in serialized
        assert "secret" not in serialized

    def test_redaction_helper_classification(self) -> None:
        assert redact_sensitive_field_names(
            ("access_token", "password_hash", "invoice_ref", "memo")
        ) == ("invoice_ref", "memo")
        assert is_sensitive_field_name("authorization")
        assert is_sensitive_field_name("card_number")
        assert is_sensitive_field_name("cvv")
        assert is_sensitive_field_name("session_id")
        assert not is_sensitive_field_name("invoice_ref")
        assert not is_sensitive_field_name("amount")
        assert not is_sensitive_field_name("directory")
        assert not is_sensitive_field_name("author")
        assert not is_sensitive_field_name("tokenizer")

    def test_unsafe_identifier_shapes_are_rejected(self) -> None:
        with pytest.raises(ValueError):
            Capability(
                action_id="bad id",
                required_fields=("x",),
                allowed_fields=("x",),
            )
        with pytest.raises(ValueError):
            Capability(
                action_id="a",
                required_fields=("semi;colon",),
                allowed_fields=("semi;colon",),
            )
        with pytest.raises(ValueError):
            RoutingProposal(action_id="line\nbreak")
        # Catalog-style identifiers with separators stay valid.
        Capability(
            action_id="internal.nextcloud_archive@1.0.0",
            required_fields=("file_ref",),
            allowed_fields=("file_ref", "next:slot"),
        )
