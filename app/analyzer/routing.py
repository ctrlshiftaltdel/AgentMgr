"""Deterministic natural-language routing for the Hub (P5-1).

The analyzer converts untrusted free text into a conservative structured
proposal: it may only *select* one locally published capability action. It can
never invent parameters, never sees the caller's structured fields values,
and never emits raw user text to the model.

Safety contract
---------------
* Outbound payloads contain only whitelisted intent terms (vocabulary) and
  a minimal projection of locally published capabilities. Raw text, field
  values, descriptions and downstream outputs are never included.
* Model output is parsed strictly: unknown keys, oversized values, unknown or
  ambiguous action selections, and missing required fields all degrade to
  None so the caller can fall back to the structured submission path.
* Model calls are bounded by a wall-clock timeout enforced at this boundary;
  late results are discarded.
* All model calls share one bounded daemon-thread pool: saturation rejects
  the new call instead of accumulating unbounded pending work, and a
  never-returning client can never block interpreter exit.
* No model client configured means the analyzer is unavailable and every call
  degrades to None (the structured entry keeps working).
"""

from __future__ import annotations

import math
import queue
import re
import threading
from collections.abc import Mapping, Sequence
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from typing import Any, Protocol

from app.analyzer.vocabulary import extract_intent_terms

DEFAULT_TIMEOUT_SECONDS = 5.0

_MAX_TEXT_LENGTH = 20_000
_MAX_INTENT_TERMS_OUT = 32
_MAX_CAPABILITIES = 64
_MAX_ACTION_ID_LENGTH = 128
_MAX_FIELD_NAME_LENGTH = 128
_MAX_FIELDS_PER_CAPABILITY = 32
_MAX_SUMMARY_LENGTH = 200
_MAX_LIST_ITEMS = 32
_MAX_CANDIDATES = 8

_PAYLOAD_SCHEMA = "agentmgr.analyzer.routing/1"

_ALLOWED_OUTPUT_KEYS: frozenset[str] = frozenset(
    {"action_id", "summary", "missing_fields", "candidates"}
)

_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9@._:/-]+$")

_SENSITIVE_FIELD_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:"
    r"password|passwd|secret|token|credential|credentials|api[_-]?key|"
    r"private[_-]?key|access[_-]?key|authorization|cookie|session[_-]?id|"
    r"card[_-]?number|cvv|ssn"
    r")(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)

_POOL_MAX_WORKERS = 4
_POOL_MAX_QUEUED_CALLS = 64
_POOL_LOCK = threading.Lock()
_SHARED_POOL: "_BoundedWorkerPool | None" = None


def is_sensitive_field_name(name: str) -> bool:
    """Return True when the field name looks like a credential or secret."""

    if not isinstance(name, str):
        return False
    return _SENSITIVE_FIELD_NAME_RE.search(name) is not None


def redact_sensitive_field_names(names: Sequence[str]) -> tuple[str, ...]:
    """Drop sensitive field names; they must never leave the process."""

    return tuple(name for name in names if not is_sensitive_field_name(name))

class ModelClient(Protocol):
    """Minimal model transport contract.

    Implementations must honor timeout_seconds and return a JSON-compatible
    dict. Everything a client returns is treated as untrusted data.
    """

    def complete(
        self, payload: dict[str, Any], *, timeout_seconds: float
    ) -> dict[str, Any]: ...


@dataclass(frozen=True)
class Capability:
    """A locally published action the analyzer may select for the user."""

    action_id: str
    required_fields: tuple[str, ...]
    allowed_fields: tuple[str, ...]

    def __post_init__(self) -> None:
        _require_bounded_str("action_id", self.action_id, _MAX_ACTION_ID_LENGTH)
        _require_bounded_field_names("required_fields", self.required_fields)
        _require_bounded_field_names("allowed_fields", self.allowed_fields)
        missing = set(self.required_fields) - set(self.allowed_fields)
        if missing:
            raise ValueError(
                "Capability required_fields must be a subset of allowed_fields: "
                + ",".join(sorted(missing))
            )


@dataclass(frozen=True)
class RoutingProposal:
    """The only thing a successful analysis may produce: an action selection."""

    action_id: str

    def __post_init__(self) -> None:
        _require_bounded_str("action_id", self.action_id, _MAX_ACTION_ID_LENGTH)


def _require_bounded_str(name: str, value: str, max_length: int) -> None:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError(
            f"{name} must be a non-empty string of at most {max_length} characters"
        )
    if _SAFE_IDENTIFIER_RE.fullmatch(value) is None:
        raise ValueError(
            f"{name} must contain only safe identifier characters "
            "(letters, digits, @ . _ : / -)"
        )


def _require_bounded_field_names(name: str, values: tuple[str, ...]) -> None:
    if not isinstance(values, tuple):
        raise ValueError(f"{name} must be a tuple of field names")
    if len(values) > _MAX_FIELDS_PER_CAPABILITY:
        raise ValueError(f"{name} must hold at most {_MAX_FIELDS_PER_CAPABILITY} fields")
    seen: set[str] = set()
    for value in values:
        _require_bounded_str(f"{name} entry", value, _MAX_FIELD_NAME_LENGTH)
        if value in seen:
            raise ValueError(f"{name} contains duplicate field name: {value}")
        seen.add(value)


def build_routing_payload(
    text: str, capabilities: Sequence[Capability]
) -> dict[str, Any]:
    """Build the strict outbound payload for a routing model call.

    The payload carries only whitelisted intent terms and the minimal
    capability projection. It never includes the raw user text, structured
    field values, capability descriptions, or downstream outputs.
    """

    # Field names are filtered here: sensitive names never leave the process.
    capability_projection = [
        {
            "action_id": capability.action_id,
            "required_fields": list(
                redact_sensitive_field_names(capability.required_fields)
            ),
            "allowed_fields": list(
                redact_sensitive_field_names(capability.allowed_fields)
            ),
        }
        for capability in capabilities
    ]
    return {
        "schema": _PAYLOAD_SCHEMA,
        "task": "select_single_action",
        "intent_terms": list(extract_intent_terms(text))[:_MAX_INTENT_TERMS_OUT],
        "capabilities": capability_projection,
        "output_contract": {
            "allowed_keys": sorted(_ALLOWED_OUTPUT_KEYS),
            "rules": (
                "action_id must equal exactly one capability action_id",
                "candidates, when present, must resolve to exactly one distinct"
                " known action_id",
                "a non-empty missing_fields answer means the user must submit"
                " structured input instead",
                "summary must stay within 200 characters",
                "unknown keys or wrong types are rejected",
            ),
        },
    }


class _BoundedWorkerPool:
    """Bounded daemon-thread pool shared by every analyzer model call.

    Workers are daemon threads, so a never-returning client can never block
    interpreter exit; the work queue is bounded, so saturation fails the new
    call instead of accumulating unbounded pending work.
    """

    def __init__(self, max_workers: int, max_queued: int) -> None:
        if not isinstance(max_workers, int) or isinstance(max_workers, bool) or max_workers < 1:
            raise ValueError("max_workers must be a positive integer")
        if not isinstance(max_queued, int) or isinstance(max_queued, bool) or max_queued < 1:
            raise ValueError("max_queued must be a positive integer")
        self._queue: "queue.Queue[tuple[Any, Future]]" = queue.Queue(maxsize=max_queued)
        self._threads = tuple(
            threading.Thread(
                target=self._work, name=f"analyzer-model-{index}", daemon=True
            )
            for index in range(max_workers)
        )
        for thread in self._threads:
            thread.start()

    @property
    def worker_threads(self) -> tuple[threading.Thread, ...]:
        return self._threads

    def submit(self, fn: Any) -> Future:
        future: Future = Future()
        # queue.Full propagates when the bounded queue is full: saturation.
        self._queue.put_nowait((fn, future))
        return future

    def _work(self) -> None:
        while True:
            task = self._queue.get()
            if task is None:  # reserved shutdown sentinel
                return
            fn, future = task
            if not future.set_running_or_notify_cancel():
                continue
            try:
                result = fn()
            except BaseException as exc:  # noqa: BLE001 - mirrored into the future
                future.set_exception(exc)
            else:
                future.set_result(result)


def _shared_pool() -> _BoundedWorkerPool:
    global _SHARED_POOL
    with _POOL_LOCK:
        if _SHARED_POOL is None:
            _SHARED_POOL = _BoundedWorkerPool(_POOL_MAX_WORKERS, _POOL_MAX_QUEUED_CALLS)
        return _SHARED_POOL


class Analyzer:
    """Optional natural-language entry point; unavailable without a client."""

    def __init__(
        self,
        client: ModelClient | None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(float(timeout_seconds))
            or float(timeout_seconds) <= 0
        ):
            raise ValueError("timeout_seconds must be a positive finite number")
        self._timeout_seconds = float(timeout_seconds)
        self._client = client

    @property
    def timeout_seconds(self) -> float:
        return self._timeout_seconds

    def propose(
        self,
        *,
        text: str,
        capabilities: Sequence[Capability],
        fields: Mapping[str, Any],
    ) -> RoutingProposal | None:
        """Return a single-action proposal, or None to degrade safely.

        None is returned when the analyzer is unconfigured, the input is
        malformed, the text carries no whitelisted intent signal, the model
        times out or fails, or the model output is invalid, ambiguous, or
        selects an action whose required fields are not supplied in fields.
        """

        if not self._inputs_usable(text, capabilities, fields):
            return None
        client = self._client
        complete = getattr(client, "complete", None)
        if not callable(complete):
            return None
        payload = build_routing_payload(text, capabilities)
        if not payload["intent_terms"]:
            # No whitelisted intent signal: calling the model with zero local
            # evidence could only produce a guess, so degrade without a call.
            return None
        output = self._invoke(complete, payload)
        if not isinstance(output, dict):
            return None
        return self._parse_output(output, capabilities, fields)

    # -- internal helpers -------------------------------------------------

    def _inputs_usable(
        self,
        text: str,
        capabilities: Sequence[Capability],
        fields: Mapping[str, Any],
    ) -> bool:
        if not isinstance(text, str) or not text or len(text) > _MAX_TEXT_LENGTH:
            return False
        if not isinstance(fields, Mapping):
            return False
        if not isinstance(capabilities, Sequence) or isinstance(capabilities, (str, bytes)):
            return False
        if not capabilities or len(capabilities) > _MAX_CAPABILITIES:
            return False
        seen_ids: set[str] = set()
        for capability in capabilities:
            if not isinstance(capability, Capability):
                return False
            if capability.action_id in seen_ids:
                # Ambiguous local configuration: two capabilities may never
                # share one action_id.
                return False
            seen_ids.add(capability.action_id)
        return True

    def _invoke(self, complete: Any, payload: dict[str, Any]) -> dict[str, Any] | None:
        """Run the model call on the shared bounded pool under the deadline."""

        try:
            future = _shared_pool().submit(
                lambda: complete(payload, timeout_seconds=self._timeout_seconds)
            )
        except Exception:
            # Pool saturated (bounded queue full): degrade instead of piling
            # up unbounded pending work.
            return None
        try:
            output = future.result(timeout=self._timeout_seconds)
        except FutureTimeoutError:
            # Hard deadline reached; a queued-but-unstarted call is cancelled
            # and a late client result is discarded.
            future.cancel()
            return None
        except Exception:
            # Client failures (network, protocol, raised errors) degrade to
            # None; the structured entry path remains authoritative.
            return None
        return output if isinstance(output, dict) else None

    def _parse_output(
        self,
        output: dict[str, Any],
        capabilities: Sequence[Capability],
        fields: Mapping[str, Any],
    ) -> RoutingProposal | None:
        if not self._output_keys_allowed(output):
            return None

        known_ids = {capability.action_id for capability in capabilities}

        action_id = output.get("action_id")
        if action_id is not None and not self._is_bounded_identifier(action_id):
            return None

        candidates: Any = output.get("candidates")
        if candidates is not None:
            selected = self._resolve_candidates(candidates, known_ids)
            if selected is None:
                return None
            if action_id is not None and action_id != selected:
                # Contradictory output: the model named both a primary action
                # and a different candidate list.
                return None
            action_id = selected

        if action_id is None:
            # Only a summary or an empty shell was returned: no decision.
            return None

        missing_fields = output.get("missing_fields")
        if missing_fields is not None:
            if not isinstance(missing_fields, list):
                return None
            if missing_fields:
                # The model itself says structured input is required.
                return None

        summary = output.get("summary")
        if summary is not None and not isinstance(summary, str):
            return None
        if isinstance(summary, str) and len(summary) > _MAX_SUMMARY_LENGTH:
            return None

        if action_id not in known_ids:
            return None
        capability = next(c for c in capabilities if c.action_id == action_id)
        required = set(capability.required_fields)
        if not required.issubset(set(fields)):
            return None
        return RoutingProposal(action_id=action_id)

    def _output_keys_allowed(self, output: dict[str, Any]) -> bool:
        if not all(isinstance(key, str) for key in output):
            return False
        return set(output) <= _ALLOWED_OUTPUT_KEYS

    def _is_bounded_identifier(self, value: Any) -> bool:
        return (
            isinstance(value, str)
            and bool(value)
            and len(value) <= _MAX_ACTION_ID_LENGTH
        )

    def _resolve_candidates(self, candidates: Any, known_ids: set[str]) -> str | None:
        if not isinstance(candidates, list):
            return None
        if not candidates or len(candidates) > _MAX_CANDIDATES:
            return None
        distinct: set[str] = set()
        for candidate in candidates:
            if not self._is_bounded_identifier(candidate):
                return None
            if candidate not in known_ids:
                return None
            distinct.add(candidate)
        if len(distinct) != 1:
            # Zero or multiple distinct candidates: ambiguous by definition.
            return None
        return next(iter(distinct))
