"""Pure-function tests for the Hub Opaque Token service (no database access).

Covers digest format/determinism, presented-value shape check, scope
validation / normalisation, TTL bounds and revocation reason format.
"""

from __future__ import annotations

import hashlib
import re
import secrets

import pytest

from app.identity.hub_tokens import (
    MAX_TTL_SECONDS,
    MIN_TTL_SECONDS,
    TOKEN_LENGTH,
    hash_token,
    is_valid_revocation_reason,
    is_valid_token_format,
    normalize_scopes,
    validate_ttl,
)

_SHA256_HEX = re.compile(r"^[a-f0-9]{64}$")


# --- digest -------------------------------------------------------------------


def test_hash_token_is_sha256_lowercase_hex_and_deterministic() -> None:
    plaintext = secrets.token_urlsafe(32)
    digest = hash_token(plaintext)
    assert _SHA256_HEX.fullmatch(digest) is not None
    assert len(digest) == 64
    assert digest == digest.lower()
    assert digest == hash_token(plaintext)
    assert digest == hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
    assert hash_token(plaintext) != hash_token(secrets.token_urlsafe(32))


def test_hash_token_hashes_utf8_bytes_and_rejects_non_str() -> None:
    assert hash_token("abc") == hashlib.sha256(b"abc").hexdigest()
    with pytest.raises(ValueError):
        hash_token(None)  # type: ignore[arg-type]


# --- presented value shape ----------------------------------------------------


def test_generated_token_matches_required_shape() -> None:
    for _ in range(10):
        token = secrets.token_urlsafe(32)
        assert len(token) == TOKEN_LENGTH == 43
        assert is_valid_token_format(token) is True


@pytest.mark.parametrize(
    "value",
    [
        "",
        "x" * 42,
        "x" * 44,
        "!" * 43,
        "x" * 42 + "=",
        "x" * 42 + " ",
        "x" * 42 + "\n",
        "x" * 42 + "é",
        "x" * 42 + "+",
        None,
        b"x" * 43,
        123,
    ],
)
def test_invalid_presented_value_shapes(value: object) -> None:
    assert is_valid_token_format(value) is False


# --- scopes -------------------------------------------------------------------


def test_normalize_scopes_dedupes_and_sorts() -> None:
    result = normalize_scopes(
        ["expense.read", "invoice:verify", "a", "expense.read", "b-c.d_e"]
    )
    assert result == ("a", "b-c.d_e", "expense.read", "invoice:verify")
    assert isinstance(result, tuple)


def test_normalize_scopes_accepts_boundaries() -> None:
    assert normalize_scopes(["a"]) == ("a",)
    assert normalize_scopes([f"scope_{index}" for index in range(32)]) == tuple(
        sorted(f"scope_{index}" for index in range(32))
    )
    longest = "a" + "b" * 63
    assert normalize_scopes([longest]) == (longest,)


@pytest.mark.parametrize(
    "scopes",
    [
        [],
        [""],
        ["Expense.Read"],
        ["expense read"],
        [" expense.read"],
        ["expense.read "],
        ["expense\nread"],
        ["expense\x00read"],
        ["expense.read\x1f"],
        ["报销"],
        ["expense/" + "read"],
        ["1scope"],
        ["_scope"],
        ["a" * 65],
        ["scope-" + "x" * 60],
        [f"scope_{index}" for index in range(33)],
        [None],
        [123],
        "expense.read",
        b"expense",
        None,
    ],
)
def test_normalize_scopes_rejects_invalid_input(scopes: object) -> None:
    with pytest.raises(ValueError):
        normalize_scopes(scopes)


# --- ttl ----------------------------------------------------------------------


def test_validate_ttl_bounds() -> None:
    assert MIN_TTL_SECONDS == 60
    assert MAX_TTL_SECONDS == 2_592_000
    assert validate_ttl(60) == 60
    assert validate_ttl(2_592_000) == 2_592_000


@pytest.mark.parametrize(
    "ttl",
    [0, -1, 59, 2_592_001, 10**9, True, False, 60.0, "60", None],
)
def test_validate_ttl_rejects_out_of_range_or_non_int(ttl: object) -> None:
    with pytest.raises(ValueError):
        validate_ttl(ttl)


# --- revocation reason --------------------------------------------------------


def test_valid_revocation_reasons() -> None:
    assert is_valid_revocation_reason("manual") is True
    assert is_valid_revocation_reason("a") is True
    assert is_valid_revocation_reason("compromised_2026") is True
    assert is_valid_revocation_reason("a" * 64) is True


@pytest.mark.parametrize(
    "reason",
    [
        "rotated",
        "",
        "Manual",
        "1manual",
        "_manual",
        "a" * 65,
        "man ual",
        "man-ual",
        "man\nual",
        "撤销",
        None,
        123,
    ],
)
def test_invalid_revocation_reasons(reason: object) -> None:
    assert is_valid_revocation_reason(reason) is False
