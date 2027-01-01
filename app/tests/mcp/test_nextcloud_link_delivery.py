"""传输链接一次性展示：开关、链接校验与页面渲染（#233）。不访问数据库或网络。

令牌和地址均为运行时拼出的合成值。
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.integrations.nextcloud import ToolCallOutcome
from app.integrations.nextcloud_b2 import aweb, link_delivery
from app.tasks.connectors import nextcloud_handoff

SANDBOX = "https://sandbox.example.invalid"
AUTHORIZE = SANDBOX + "/apps/mcp/oauth/authorize"
ENV = {
    link_delivery.ENV_LINK_DELIVERY_ENABLED: "true",
    link_delivery.ENV_LINK_DELIVERY_SANDBOX_URL: SANDBOX,
    link_delivery.ENV_LINK_DELIVERY_TEST_UID: "synthetic-test-account",
}
EXPIRES = "2027-01-01T00:15:00Z"


def url(kind: str, base: str = SANDBOX + "/apps/mcp/checkout/") -> str:
    return base + "_".join(("ncmcp", "co", kind, "a" * 32))


def outcome(document: Any) -> ToolCallOutcome:
    return ToolCallOutcome(
        is_error=False, content=({"type": "text", "text": json.dumps(document)},)
    )


def policy() -> link_delivery.LinkDeliveryPolicy:
    resolved = link_delivery.link_delivery_from_env(AUTHORIZE, ENV)
    assert resolved is not None
    return resolved


def test_link_tool_sets_agree() -> None:
    assert link_delivery.LINK_TOOLS == nextcloud_handoff._LINK_RESULT_TOOLS


@pytest.mark.parametrize(
    "override",
    [
        {link_delivery.ENV_LINK_DELIVERY_ENABLED: ""},
        {link_delivery.ENV_LINK_DELIVERY_ENABLED: "1"},
        {link_delivery.ENV_LINK_DELIVERY_SANDBOX_URL: ""},
        {link_delivery.ENV_LINK_DELIVERY_SANDBOX_URL: "https://other.example.invalid"},
        {link_delivery.ENV_LINK_DELIVERY_TEST_UID: " "},
    ],
)
def test_disabled_unless_every_setting_is_explicit(override) -> None:
    assert link_delivery.link_delivery_from_env(AUTHORIZE, {**ENV, **override}) is None
    assert link_delivery.link_delivery_from_env(AUTHORIZE, {}) is None


def test_only_link_and_expiry_are_extracted() -> None:
    upload = policy().parse(
        "files_upload",
        outcome(
            {"uploadUrl": url("c"), "expiresAt": EXPIRES, "curl": "curl " + url("c")}
        ),
    )
    assert upload == link_delivery.TransferLinks(EXPIRES, url("c"))
    indexed = SANDBOX + "/index.php/apps/mcp/checkout/"
    checkout = policy().parse(
        "files_checkout",
        outcome(
            {
                "download_url": url("d", indexed),
                "upload_url": url("u"),
                "expires_at": EXPIRES,
            }
        ),
    )
    assert checkout is not None
    assert checkout.download_url == url("d", indexed)
    assert checkout.upload_url == url("u")
    assert url("u") not in repr(checkout)


@pytest.mark.parametrize(
    "link",
    [
        None,
        url("c").replace("https://", "http://"),
        url("c", "https://other.example.invalid/apps/mcp/checkout/"),
        url("c", SANDBOX.replace("//", "//synthetic" + "@") + "/apps/mcp/checkout/"),
        url("c", SANDBOX + ":8443/apps/mcp/checkout/"),
        url("c", SANDBOX + "/elsewhere/"),
        url("c", SANDBOX + "/apps/mcp/checkout/../checkout/"),
        url("c") + "?next=1",
        url("c") + "#x",
        url("c") + "/extra",
        url("d"),
        SANDBOX + "/apps/mcp/checkout/short",
    ],
)
def test_unverified_destination_is_not_a_link(link) -> None:
    document = {"uploadUrl": link, "expiresAt": EXPIRES}
    assert policy().parse("files_upload", outcome(document)) is None


@pytest.mark.parametrize(
    "result",
    [
        outcome({"requiresSharedConfirmation": True}),
        outcome({"uploadUrl": url("c")}),
        outcome({"download_url": url("d"), "expires_at": EXPIRES}),
        ToolCallOutcome(is_error=False, content=({"type": "text", "text": "ok"},)),
        ToolCallOutcome(is_error=False),
    ],
)
def test_missing_link_is_never_issued(result) -> None:
    assert policy().parse("files_upload", result) is None
    assert policy().parse("files_checkout", result) is None


@pytest.mark.parametrize(
    "extra",
    [
        {"status": "queued"},
        {"outcome": "queued"},
        {"requiresConfirmation": True},
        {"requiresSharedConfirmation": True},
        {"error": "synthetic"},
        {"partial": True},
    ],
)
def test_legal_link_with_contrary_evidence_is_not_issued(extra) -> None:
    document = {"uploadUrl": url("c"), "expiresAt": EXPIRES}
    assert policy().parse("files_upload", outcome(document)) is not None
    assert policy().parse("files_upload", outcome({**document, **extra})) is None


def test_legal_link_with_contradicting_structure_is_not_issued() -> None:
    document = {"uploadUrl": url("c"), "expiresAt": EXPIRES}
    answered = ToolCallOutcome(
        is_error=False,
        content=({"type": "text", "text": json.dumps(document)},),
        structured_content={"status": "queued"},
    )
    assert policy().parse("files_upload", answered) is None


def test_page_shows_links_without_caching_or_repr() -> None:
    links = link_delivery.TransferLinks(EXPIRES, url("u"), url("d"))
    result = aweb.AWebOutcome(code="link_issued_unverified", links=links)
    assert url("u") not in repr(result)

    page = aweb._page(200, result.code, "synthetic", links=links)

    body = page.body.decode()
    assert url("u") in body and url("d") in body
    assert "还没有记为成功" in body
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["referrer-policy"] == "no-referrer"
    assert all(url("u") not in value for value in page.headers.values())
