"""Shared parsing and value rules for the Nextcloud read projection (#229)."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, NoReturn

MAX_COUNT = 1000
MAX_ITEMS = 50
#: Encoded size of one item list.  The Hub stores at most 16 KiB per result.
MAX_ITEMS_BYTES = 12 * 1024
MAX_TITLE_CHARS = 80
#: A longer title is withheld whole; cutting it first could split a secret.
MAX_TITLE_INPUT_CHARS = 1024

_WITHHELD = "[withheld]"
_MASK = "[masked]"
_SECRET_WORDS = re.compile(
    r"pass(?:word|wd)|secret|token|api[-_ ]?key|private[-_ ]?key"
    r"|密码|口令|密钥|令牌",
    re.IGNORECASE,
)
# Both patterns only start at the beginning of a run. Retrying inside a run
# that does not match would take quadratic time.
_URL = re.compile(
    r"(?<![a-z0-9+.-])([0-9+.-]*)[a-z][a-z0-9+.-]*://\S+", re.IGNORECASE
)
_EMAIL = re.compile(r"(?<![^\s@/])[^\s@/]+@[^\s@/]+")
_LONG_WORD = re.compile(r"[A-Za-z0-9_+=-]{24,}")
_DIGITS = re.compile(r"(?:\d[ .-]?){9,}\d|\d{6,}")
_ISO = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2}))?"
)
class _Unrecognized(Exception):
    """The result does not have the verified shape."""


Projector = Callable[[Sequence[Any]], dict[str, Any]]


# -- parsing ------------------------------------------------------------------


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate_json_key")
    return document


def _reject_constant(value: str) -> NoReturn:
    raise ValueError("non_finite_number")


def _document(block: Any) -> Any:
    if not isinstance(block, Mapping) or block.get("type") != "text":
        raise _Unrecognized
    text = block.get("text")
    if not isinstance(text, str):
        raise _Unrecognized
    try:
        return json.loads(
            text, object_pairs_hook=_unique_keys, parse_constant=_reject_constant
        )
    except (ValueError, RecursionError):
        raise _Unrecognized from None


def _only(content: Sequence[Any]) -> Any:
    if len(content) != 1:
        raise _Unrecognized
    return _document(content[0])


def _require(value: Any, kind: type) -> Any:
    if type(value) is not kind:
        raise _Unrecognized
    return value


# -- values -------------------------------------------------------------------


def _mask_long_word(match: re.Match[str]) -> str:
    word = match.group(0)
    return _MASK if any(char.isdigit() for char in word) else word


def _title(value: str) -> dict[str, Any]:
    if len(value) > MAX_TITLE_INPUT_CHARS:
        return {"title": _WITHHELD, "masked": True}
    text = unicodedata.normalize("NFKC", value)
    # Drops control, format (including bidi overrides) and surrogate characters.
    text = "".join(c for c in text if not unicodedata.category(c).startswith("C"))
    # NFKC can expand one character into many.
    if len(text) > MAX_TITLE_INPUT_CHARS:
        return {"title": _WITHHELD, "masked": True}
    if _SECRET_WORDS.search(text):
        return {"title": _WITHHELD, "masked": True}
    masked = _URL.sub(lambda match: match.group(1) + _MASK, text)
    masked = _EMAIL.sub(_MASK, masked)
    masked = _LONG_WORD.sub(_mask_long_word, masked)
    masked = _DIGITS.sub(_MASK, masked)
    item: dict[str, Any] = {"title": masked[:MAX_TITLE_CHARS]}
    if masked != text:
        item["masked"] = True
    if len(masked) > MAX_TITLE_CHARS:
        item["cut"] = True
    return item


def _when(value: Any) -> str | None:
    return value if isinstance(value, str) and _ISO.fullmatch(value) else None


def _modified(value: Any) -> str | None:
    """Reformat the upstream HTTP date; anything else is dropped."""
    if not isinstance(value, str) or not value.endswith(" GMT"):
        return None
    try:
        parsed = parsedate_to_datetime(value)
        return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError):
        return None


def _number(value: Any, maximum: int) -> int | None:
    return value if type(value) is int and 0 <= value <= maximum else None


def _flag(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _present(**values: Any) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not None}


def _items(
    rows: Any, build: Callable[[Mapping[str, Any]], dict[str, Any]]
) -> dict[str, Any]:
    _require(rows, list)
    # Every row is checked, including those that do not fit.
    built = [build(_require(row, dict)) for row in rows]
    kept: list[dict[str, Any]] = []
    for item in built[:MAX_ITEMS]:
        encoded = json.dumps([*kept, item], ensure_ascii=False)
        if len(encoded.encode("utf-8")) > MAX_ITEMS_BYTES:
            break
        kept.append(item)
    return {
        "items": kept,
        "total": min(len(built), MAX_COUNT),
        "truncated": len(kept) < len(built),
    }


# -- counts, codes and page markers --------------------------------------------


def _rows(value: Any) -> list[Mapping[str, Any]]:
    return [_require(row, dict) for row in _require(value, list)]


def _count(values: Sequence[Any]) -> int:
    return min(len(values), MAX_COUNT)


def _code(value: Any, allowed: frozenset[str]) -> str | None:
    return value if isinstance(value, str) and value in allowed else None


def _tally(values: Sequence[Any], allowed: frozenset[str]) -> dict[str, int]:
    """Count the values of a closed set; anything else is not named."""
    counts: dict[str, int] = {}
    for value in values:
        key = _code(value, allowed) or "other"
        counts[key] = min(counts.get(key, 0) + 1, MAX_COUNT)
    return counts


def _has_more_by_cursor(document: Mapping[str, Any], key: str) -> bool:
    """Report that a further page exists without returning the opaque cursor."""
    if key not in document:
        raise _Unrecognized
    value = document[key]
    if value is not None and not isinstance(value, str):
        raise _Unrecognized
    return value is not None


def _epoch(value: Any) -> str | None:
    if type(value) is not int or not 0 < value < 2**36:
        return None
    try:
        return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return None


def _file_type(mime: Any) -> str | None:
    if not isinstance(mime, str):
        return None
    if mime == "httpd/unix-directory":
        return "folder"
    if mime == "application/pdf":
        return "pdf"
    if mime.startswith(
        (
            "application/vnd.openxmlformats-officedocument.",
            "application/vnd.oasis.opendocument.",
            "application/vnd.ms-",
            "application/msword",
        )
    ):
        return "office"
    major = mime.split("/", 1)[0]
    return major if major in {"audio", "image", "text", "video"} else "other"
