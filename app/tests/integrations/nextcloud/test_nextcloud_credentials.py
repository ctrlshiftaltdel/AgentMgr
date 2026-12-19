"""凭据封装的遮蔽契约：repr / str 恒遮蔽，scheme 闭集，透传原值。"""

from __future__ import annotations

import pytest

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.tests.integrations.nextcloud.fake_upstream import (
    SECRET_FRAGMENTS,
    SYNTHETIC_BASIC,
    SYNTHETIC_BEARER,
)


@pytest.mark.parametrize("value", [SYNTHETIC_BASIC, SYNTHETIC_BEARER])
def test_credentials_accept_closed_scheme_set(value: str) -> None:
    credentials = NextcloudCredentials.from_authorization_header(value)
    assert credentials.scheme == value.split(" ", 1)[0]
    assert credentials.secret == value
    assert credentials.cache_key_material() == value


@pytest.mark.parametrize(
    "value",
    [
        "Digest synthetic-value",
        "basic synthetic-value",
        "bearer synthetic-value",
        "Bearer   ",
        "Bearer",
        "",
        "   ",
    ],
)
def test_credentials_reject_unknown_or_empty_schemes(value: str) -> None:
    with pytest.raises(ValueError):
        NextcloudCredentials.from_authorization_header(value)


def test_credentials_reject_surrounding_whitespace() -> None:
    with pytest.raises(ValueError):
        NextcloudCredentials(f"  {SYNTHETIC_BEARER}  ")


def test_credentials_repr_and_str_are_redacted() -> None:
    credentials = NextcloudCredentials.from_authorization_header(SYNTHETIC_BEARER)
    for rendered in (repr(credentials), str(credentials), f"{credentials!s}"):
        for fragment in SECRET_FRAGMENTS:
            assert fragment not in rendered
        assert "<redacted>" in rendered
        assert "Bearer" in rendered


def test_credentials_never_leak_via_common_formatting() -> None:
    credentials = NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)
    rendered = f"value={credentials!r} / {credentials}"
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in rendered


def test_credentials_equality_and_hash_use_header_value_only() -> None:
    first = NextcloudCredentials.from_authorization_header(SYNTHETIC_BEARER)
    second = NextcloudCredentials.from_authorization_header(SYNTHETIC_BEARER)
    other = NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)
    assert first == second
    assert hash(first) == hash(second)
    assert first != other
    assert first != "not-credentials"
