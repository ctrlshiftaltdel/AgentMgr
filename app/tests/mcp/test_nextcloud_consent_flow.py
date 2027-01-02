"""End-to-end B2 PRG /consent flow, 11-row matrix, 5-branch settle & preflight (#245)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.governance.nextcloud_text_release_gate import (
    ENV_TEXT_RELEASE_COMPANY_ID,
    ENV_TEXT_RELEASE_EMPLOYEE_ID,
    ENV_TEXT_RELEASE_ENABLED,
    ENV_TEXT_RELEASE_SANDBOX_URL,
    ENV_TEXT_RELEASE_TEST_UID,
    ENV_TEXT_RELEASE_TOKEN_ID,
    TextReleaseGate,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.identity.models import EmployeeChannelBinding, HubToken
from app.integrations.nextcloud import ToolCallOutcome
from app.integrations.nextcloud_b2 import read_relay
from app.integrations.nextcloud_b2.aweb import (
    AWEB_CONSENT_COOKIE_NAME,
    AWEB_FLOW_COOKIE_NAME,
    AWEB_RESULT_HEADER,
    aweb_read_consent_path,
)
from app.integrations.nextcloud_b2.factory import (
    ENABLE_NEXTCLOUD_AWEB_ENV,
    ENABLE_NEXTCLOUD_AWEB_READ_ENV,
    ENV_AWEB_REDIRECT_URI,
    create_relay_app,
)
from app.integrations.nextcloud_b2.text_delivery import (
    PendingConsentEntry,
    PendingConsentStore,
)
from app.plans import read_deliveries
from app.plans.models import (
    DECLINED_REASON_CODE,
    HubRequest,
    NextcloudReadDelivery,
    NextcloudReadHandoff,
)
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.security.approval.config import TrustedPageSettings
from app.security.approval.service import TrustedGovernanceService
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    _body,
    _client,
    _schema,  # noqa: F401 - fixture
    _submit,
    session,  # noqa: F401 - fixture
)
from app.tests.conftest import REPO_ROOT
from app.tests.integrations.nextcloud.fake_upstream import SYNTHETIC_UID
from app.tests.mcp.test_nextcloud_hub_relay_flow import (
    CLOUD,
    ORIGIN,
    _hub_and_relay,
    _open_relay,
)

RESULT_HEADER = AWEB_RESULT_HEADER
VALID_LIST_OUTCOME = ToolCallOutcome(
    is_error=False,
    content=(
        {
            "type": "text",
            "text": json.dumps(
                [
                    {
                        "name": "项目周报.txt",
                        "path": "/项目资料/项目周报.txt",
                        "isDir": False,
                        "size": 42,
                        "mtime": "Fri, 01 Jan 2027 08:00:00 GMT",
                        "contentType": "text/plain",
                        "etag": "secret-etag",
                    },
                    {
                        "name": "项目周报.txt",
                        "path": "/归档/项目周报.txt",
                        "isDir": False,
                        "size": 50,
                        "contentType": "text/plain",
                    },
                ],
                ensure_ascii=False,
            ),
        },
    )
)


class _CsrfParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.csrf: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "input":
            d = dict(attrs)
            if d.get("name") == "csrf_token":
                self.csrf = d.get("value")


def _set_gate_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    company_id: int,
    employee_id: int,
    token_id: int,
    test_uid: str = SYNTHETIC_UID,
) -> None:
    monkeypatch.setenv(ENV_TEXT_RELEASE_ENABLED, "true")
    monkeypatch.setenv(ENV_TEXT_RELEASE_SANDBOX_URL, CLOUD)
    monkeypatch.setenv(ENV_TEXT_RELEASE_COMPANY_ID, str(company_id))
    monkeypatch.setenv(ENV_TEXT_RELEASE_EMPLOYEE_ID, str(employee_id))
    monkeypatch.setenv(ENV_TEXT_RELEASE_TEST_UID, test_uid)
    monkeypatch.setenv(ENV_TEXT_RELEASE_TOKEN_ID, str(token_id))


def _clear_gate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        ENV_TEXT_RELEASE_ENABLED,
        ENV_TEXT_RELEASE_SANDBOX_URL,
        ENV_TEXT_RELEASE_COMPANY_ID,
        ENV_TEXT_RELEASE_EMPLOYEE_ID,
        ENV_TEXT_RELEASE_TEST_UID,
        ENV_TEXT_RELEASE_TOKEN_ID,
    ):
        monkeypatch.delenv(var, raising=False)


def _issue_ro_token(session: Session) -> tuple[Any, int, int, int]:
    company_id, employee_id, admin_id = session.execute(
        text(
            "SELECT company_id, employee_id, issued_by_employee_id "
            "FROM hub_tokens LIMIT 1"
        )
    ).one()
    ro = issue_token(
        session,
        principal=Principal(employee_id=admin_id, company_id=company_id),
        employee_id=employee_id,
        scopes=("hub.read",),
        ttl=3600,
    )
    session.commit()
    return ro, company_id, employee_id, admin_id


def _follow_to_consent(
    browser: TestClient, read_url: str
) -> tuple[str, str, str]:
    """Drive GET /reads -> 303 authorize -> GET /callback -> 303 /consent."""
    start = browser.get(urlsplit(read_url).path)
    assert start.status_code == 303, start.text
    qs = parse_qs(urlsplit(start.headers["location"]).query)
    callback = browser.get(
        "/aweb/nextcloud/oauth/callback",
        params={"code": "synthetic-code", "state": qs["state"][0]},
    )
    assert callback.status_code == 303, callback.text
    assert callback.headers[RESULT_HEADER] == "consent_pending"
    assert callback.headers["referrer-policy"] == "no-referrer"
    location = callback.headers["location"]
    assert "code=" not in location and "state=" not in location
    set_cookies = callback.headers.get_list("set-cookie")
    assert any(
        AWEB_FLOW_COOKIE_NAME in c and "Max-Age=0" in c for c in set_cookies
    )
    consent_cookie_hdr = [
        c for c in set_cookies if c.startswith(f"{AWEB_CONSENT_COOKIE_NAME}=")
    ]
    assert len(consent_cookie_hdr) == 1
    assert f"Path={location}" in consent_cookie_hdr[0]
    assert "HttpOnly" in consent_cookie_hdr[0]
    assert "Secure" in consent_cookie_hdr[0]
    assert "samesite=lax" in consent_cookie_hdr[0].lower()
    session_id = consent_cookie_hdr[0].split("=", 1)[1].split(";", 1)[0]
    handoff_id = location.rstrip("/").split("/")[-2]
    return handoff_id, location, session_id


def _post_consent(
    browser: TestClient,
    location: str,
    *,
    session_id: str | None,
    data: dict[str, str] | bytes,
    origin: str | None = ORIGIN,
    sec_fetch_site: str | None = "same-origin",
    content_type: str = "application/x-www-form-urlencoded",
) -> Any:
    headers: dict[str, str] = {"Content-Type": content_type}
    if origin is not None:
        headers["Origin"] = origin
    if sec_fetch_site is not None:
        headers["Sec-Fetch-Site"] = sec_fetch_site
    cookies = {AWEB_CONSENT_COOKIE_NAME: session_id} if session_id is not None else {}
    return browser.post(location, content=data if isinstance(data, bytes) else None, data=None if isinstance(data, bytes) else data, headers=headers, cookies=cookies)


def _cookie_cleared(response: Any, location: str) -> bool:
    for hdr in response.headers.get_list("set-cookie"):
        if (
            hdr.startswith(f"{AWEB_CONSENT_COOKIE_NAME}=")
            and "Max-Age=0" in hdr
            and f"Path={location}" in hdr
        ):
            return True
    return False


def _patch_read_outcome(
    monkeypatch: pytest.MonkeyPatch, outcome: ToolCallOutcome
) -> None:
    orig = read_relay.connector.execute_read_call

    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        res = await orig(*args, **kwargs)
        from dataclasses import replace

        return replace(res, outcome=outcome)

    monkeypatch.setattr(read_relay.connector, "execute_read_call", wrapped)


def test_prg_consent_approve_and_multi_tab_isolation(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    _patch_read_outcome(monkeypatch, VALID_LIST_OUTCOME)
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        _issued,
        _upstream,
        _token,
    ):
        ro, cid, eid, _aid = _issue_ro_token(session)
        _set_gate_env(monkeypatch, company_id=cid, employee_id=eid, token_id=ro.token_id)
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )
        r1 = _submit(hub, ro, _body("tab-1", tool="nextcloud.files.list")).json()
        r2 = _submit(hub, ro, _body("tab-2", tool="nextcloud.files.list")).json()

        hid1, loc1, sid1 = _follow_to_consent(browser, r1["read"]["url"])
        hid2, loc2, sid2 = _follow_to_consent(browser, r2["read"]["url"])
        assert loc1 != loc2 and sid1 != sid2

        # GET /consent headers and preview.
        g1 = browser.get(loc1, cookies={AWEB_CONSENT_COOKIE_NAME: sid1})
        assert g1.status_code == 200
        assert g1.headers[RESULT_HEADER] == "consent_preview"
        assert g1.headers["referrer-policy"] == "same-origin"
        assert g1.headers["cache-control"] == "no-store"
        assert "form-action 'self'" in g1.headers["content-security-policy"]
        assert "项目周报.txt" in g1.text
        assert "secret-etag" not in g1.text
        p1 = _CsrfParser()
        p1.feed(g1.text)
        assert p1.csrf

        g2 = browser.get(loc2, cookies={AWEB_CONSENT_COOKIE_NAME: sid2})
        p2 = _CsrfParser()
        p2.feed(g2.text)
        assert p2.csrf and p2.csrf != p1.csrf

        # Tab 2 declines while tab 1 approves independently.
        d2 = _post_consent(
            browser, loc2, session_id=sid2, data={"action": "decline", "csrf_token": p2.csrf}
        )
        assert d2.status_code == 200
        assert d2.headers[RESULT_HEADER] == "consent_declined"
        assert _cookie_cleared(d2, loc2)

        a1 = _post_consent(
            browser, loc1, session_id=sid1, data={"action": "approve", "csrf_token": p1.csrf}
        )
        assert a1.status_code == 200
        assert a1.headers[RESULT_HEADER] == "consent_approved"
        assert _cookie_cleared(a1, loc1)

    row1 = read_deliveries.load_by_handoff(session, hid1)
    row2 = read_deliveries.load_by_handoff(session, hid2)
    h1 = session.scalar(
        select(NextcloudReadHandoff).where(NextcloudReadHandoff.handoff_id == hid1)
    )
    assert row1 is not None and row1.status == "AVAILABLE"
    assert row1.expires_at == h1.settled_at + timedelta(seconds=300)
    assert row1.payload["duplicate_names"] == ["项目周报.txt"]
    assert row2 is not None and row2.status == "DECLINED"
    assert row2.reason_code == DECLINED_REASON_CODE and row2.payload is None


def test_post_consent_matrix_rows_1_to_4_and_6_8_9a_9b_9c(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    _patch_read_outcome(monkeypatch, VALID_LIST_OUTCOME)
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        _issued,
        _upstream,
        _token,
    ):
        ro, cid, eid, aid = _issue_ro_token(session)
        _set_gate_env(monkeypatch, company_id=cid, employee_id=eid, token_id=ro.token_id)
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )

        def stage(key: str) -> tuple[str, str, str, str]:
            r = _submit(hub, ro, _body(key, tool="nextcloud.files.list")).json()
            hid, loc, sid = _follow_to_consent(browser, r["read"]["url"])
            g = browser.get(loc, cookies={AWEB_CONSENT_COOKIE_NAME: sid})
            p = _CsrfParser()
            p.feed(g.text)
            assert p.csrf
            return hid, loc, sid, p.csrf

        # Rows 1 & 2 preserve entry and do NOT clear cookie.
        hid, loc, sid, csrf = stage("mx-1234")
        for bad_origin, bad_sfs in (
            (None, "same-origin"),
            ("null", "same-origin"),
            ("https://evil.example", "same-origin"),
            (ORIGIN, "cross-site"),
        ):
            r = _post_consent(
                browser, loc, session_id=sid, data={"action": "approve", "csrf_token": csrf},
                origin=bad_origin, sec_fetch_site=bad_sfs,
            )
            assert r.status_code == 403
            if bad_origin in ("null", "https://evil.example"):
                assert "forbidden_origin" in r.text
            else:
                assert r.headers[RESULT_HEADER] == "origin_invalid"
            assert not _cookie_cleared(r, loc)
        r = _post_consent(browser, loc, session_id=sid, data={"action": "bogus", "csrf_token": csrf})
        assert r.status_code == 400 and r.headers[RESULT_HEADER] == "invalid_action"
        assert not _cookie_cleared(r, loc)

        # Row 3 forged cookie clears cookie and does NOT evict legitimate entry.
        r = _post_consent(browser, loc, session_id="forged", data={"action": "approve", "csrf_token": csrf})
        assert r.status_code == 410 and r.headers[RESULT_HEADER] == "consent_expired"
        assert _cookie_cleared(r, loc)

        # Row 4 wrong CSRF destroys entry and clears cookie.
        r = _post_consent(browser, loc, session_id=sid, data={"action": "approve", "csrf_token": "bad"})
        assert r.status_code == 403 and r.headers[RESULT_HEADER] == "csrf_invalid"
        assert _cookie_cleared(r, loc)
        assert read_deliveries.load_by_handoff(session, hid) is None

        # Row 9a concurrent approve vs decline -> exactly one wins.
        hid9a, loc9a, sid9a, csrf9a = stage("mx-9a")
        barrier = threading.Barrier(2)

        def fire(act: str) -> tuple[int, str]:
            barrier.wait()
            resp = _post_consent(
                browser, loc9a, session_id=sid9a, data={"action": act, "csrf_token": csrf9a}
            )
            return resp.status_code, resp.headers[RESULT_HEADER]

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = sorted(pool.map(fire, ["approve", "decline"]))
        assert results[0][0] == 200
        assert results[1] == (410, "consent_expired")
        assert read_deliveries.load_by_handoff(session, hid9a) is not None

        # Row 9b pre-commit failure (flush raises).
        hid9b, loc9b, sid9b, csrf9b = stage("mx-9b")
        orig_rec = read_deliveries.record_approved

        def boom_flush(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("pre-commit boom")

        monkeypatch.setattr(read_deliveries, "record_approved", boom_flush)
        r = _post_consent(
            browser, loc9b, session_id=sid9b, data={"action": "approve", "csrf_token": csrf9b}
        )
        assert r.status_code == 503 and r.headers[RESULT_HEADER] == "consent_unavailable"
        assert _cookie_cleared(r, loc9b)
        assert read_deliveries.load_by_handoff(session, hid9b) is None
        monkeypatch.setattr(read_deliveries, "record_approved", orig_rec)

        # Row 9c uncertain commit (both approve and decline).
        for act, key in (("approve", "mx-9c-a"), ("decline", "mx-9c-d")):
            hid9c, loc9c, sid9c, csrf9c = stage(key)
            orig_commit = Session.commit

            def boom_commit(self: Session) -> Any:
                raise OperationalError("commit lost", {}, Exception("lost"))

            monkeypatch.setattr(Session, "commit", boom_commit)
            r = _post_consent(
                browser, loc9c, session_id=sid9c, data={"action": act, "csrf_token": csrf9c}
            )
            monkeypatch.setattr(Session, "commit", orig_commit)
            assert (
                r.status_code == 503
                and r.headers[RESULT_HEADER] == "consent_outcome_unknown"
            )
            assert _cookie_cleared(r, loc9c)

        # Row 6 defensive cancelled request check (abnormal DB state fixture).
        hid6, loc6, sid6, csrf6 = stage("mx-6-cancel")
        session.execute(
            update(HubRequest)
            .where(
                HubRequest.id
                == select(NextcloudReadHandoff.request_id)
                .where(NextcloudReadHandoff.handoff_id == hid6)
                .scalar_subquery()
            )
            .values(status="cancelled")
        )
        session.commit()
        r = _post_consent(
            browser, loc6, session_id=sid6, data={"action": "approve", "csrf_token": csrf6}
        )
        assert r.status_code == 409 and r.headers[RESULT_HEADER] == "request_cancelled"
        assert _cookie_cleared(r, loc6)
        assert read_deliveries.load_by_handoff(session, hid6) is None

        # Row 8 decline after token revocation rolls back without DECLINED row.
        hid8, loc8, sid8, csrf8 = stage("mx-8-revoked")
        revoke_token(
            session,
            principal=Principal(employee_id=aid, company_id=cid),
            token_id=ro.token_id,
            reason="revoked_before_decline",
        )
        session.commit()
        r = _post_consent(
            browser, loc8, session_id=sid8, data={"action": "decline", "csrf_token": csrf8}
        )
        assert r.status_code == 403 and r.headers[RESULT_HEADER] == "consent_denied"
        assert _cookie_cleared(r, loc8)
        assert read_deliveries.load_by_handoff(session, hid8) is None


def test_read_relay_branch_2_refused_and_branch_3_cancelled_and_branch_5_uncertain(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "true")
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        _issued,
        _upstream,
        _token,
    ):
        ro, cid, eid, _aid = _issue_ro_token(session)
        _set_gate_env(monkeypatch, company_id=cid, employee_id=eid, token_id=ro.token_id)
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )

        # Branch 2: invalid upstream payload commits COMPLETED + REFUSED, zero enqueue.
        _patch_read_outcome(
            monkeypatch,
            ToolCallOutcome(
                is_error=False, content=({"type": "text", "text": "not-json"},)
            ),
        )
        r2 = _submit(hub, ro, _body("br-2", tool="nextcloud.files.list")).json()
        opened2 = _open_relay(browser, r2["read"]["url"])
        assert opened2.status_code == 200
        assert opened2.headers[RESULT_HEADER] == "completed"
        refused = read_deliveries.load_by_handoff(session, r2["read"]["handoff_id"])
        assert refused is not None and refused.status == "REFUSED"
        assert refused.reason_code == "invalid_metadata_json"

        # Branch 3: concurrent cancel commits COMPLETED only (no result, no REFUSED, no enqueue).
        _patch_read_outcome(monkeypatch, VALID_LIST_OUTCOME)
        r3 = _submit(hub, ro, _body("br-3", tool="nextcloud.files.list")).json()
        orig_settle_b3 = read_relay.NextcloudReadRelayService._settle

        def cancel_before_settle(self: Any, handoff_id: str, **kwargs: Any) -> Any:
            with Session(engine) as db:
                db.execute(
                    update(HubRequest)
                    .where(HubRequest.request_id == r3["request_id"])
                    .values(status="cancelled")
                )
                db.commit()
            return orig_settle_b3(self, handoff_id, **kwargs)

        monkeypatch.setattr(
            read_relay.NextcloudReadRelayService, "_settle", cancel_before_settle
        )
        opened3 = _open_relay(browser, r3["read"]["url"])
        monkeypatch.setattr(read_relay.NextcloudReadRelayService, "_settle", orig_settle_b3)
        assert opened3.status_code == 409
        assert opened3.headers[RESULT_HEADER] == "request_cancelled"
        h3 = session.scalar(
            select(NextcloudReadHandoff)
            .where(NextcloudReadHandoff.handoff_id == r3["read"]["handoff_id"])
            .execution_options(populate_existing=True)
        )
        assert h3 is not None and h3.status == "COMPLETED" and h3.result is None
        assert read_deliveries.load_by_handoff(session, r3["read"]["handoff_id"]) is None

        # Branch 4: pre-commit failure triggers single FAILED settle via finally.
        _patch_read_outcome(monkeypatch, VALID_LIST_OUTCOME)
        orig_settle = read_relay.NextcloudReadRelayService._settle
        calls4: list[str] = []

        def fake_pre_commit(self: Any, handoff_id: str, **kwargs: Any) -> Any:
            calls4.append(kwargs["status"])
            if kwargs["status"] == "COMPLETED":
                return read_relay._SettleOutcome("pre_commit_failed", None)
            return orig_settle(self, handoff_id, **kwargs)

        monkeypatch.setattr(
            read_relay.NextcloudReadRelayService, "_settle", fake_pre_commit
        )
        r4 = _submit(hub, ro, _body("br-4", tool="nextcloud.files.list")).json()
        opened4 = _open_relay(browser, r4["read"]["url"])
        monkeypatch.setattr(read_relay.NextcloudReadRelayService, "_settle", orig_settle)
        assert opened4.status_code == 200
        assert opened4.headers[RESULT_HEADER] == "result_not_recorded"
        assert calls4 == ["COMPLETED", "FAILED"]

        # Branch 5: commit uncertain stops finally second settle and skips enqueue.
        _patch_read_outcome(monkeypatch, VALID_LIST_OUTCOME)
        calls: list[str] = []

        def fake_uncertain(self: Any, handoff_id: str, **kwargs: Any) -> Any:
            calls.append(kwargs["status"])
            return read_relay._SettleOutcome("commit_uncertain", None)

        monkeypatch.setattr(
            read_relay.NextcloudReadRelayService, "_settle", fake_uncertain
        )
        r5 = _submit(hub, ro, _body("br-5", tool="nextcloud.files.list")).json()
        opened5 = _open_relay(browser, r5["read"]["url"])
        monkeypatch.setattr(read_relay.NextcloudReadRelayService, "_settle", orig_settle)
        assert opened5.status_code == 200
        assert opened5.headers[RESULT_HEADER] == "result_not_recorded"
        assert calls == ["COMPLETED"]


def test_b2_lifespan_purges_expired_and_clears_on_shutdown(
    engine: Engine, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    _clear_gate_env(monkeypatch)
    monkeypatch.setenv(ENABLE_NEXTCLOUD_AWEB_READ_ENV, "false")
    store = PendingConsentStore()
    now = datetime.now(UTC)
    store.put(
        PendingConsentEntry(
            handoff_id="rdh_life0001",
            payload_kind="files_read",
            payload={"text": "x"},
            content_bytes=12,
            canonical_sha256="c" * 64,
            settled_at=now,
            consent_expires_at=now + timedelta(milliseconds=80),
        ),
        expires_at_utc=now + timedelta(milliseconds=80),
    )
    app = create_relay_app(
        settings=TrustedPageSettings(
            authorize_url=CLOUD + "/apps/mcp/oauth/authorize",
            token_url=CLOUD + "/apps/mcp/oauth/token",
            client_id="synthetic-client",
            redirect_uri=ORIGIN + "/aweb/nextcloud/oauth/callback",
            session_secret="s" * 64,
        ),
        session_factory=lambda: Session(engine),
        consent_store=store,
        consent_purge_interval_seconds=0.05,
    )
    with TestClient(app, base_url=ORIGIN):
        time.sleep(0.25)
        assert len(store) == 0
        # Insert a fresh entry; shutdown must clear it.
        later = datetime.now(UTC) + timedelta(seconds=60)
        store.put(
            PendingConsentEntry(
                handoff_id="rdh_life0002",
                payload_kind="files_read",
                payload={"text": "y"},
                content_bytes=12,
                canonical_sha256="d" * 64,
                settled_at=datetime.now(UTC),
                consent_expires_at=later,
            ),
            expires_at_utc=later,
        )
        assert len(store) == 1
    assert len(store) == 0


def test_preflight_validates_text_release_env_without_echoing_values() -> None:
    base_env = {
        "PATH": os.environ.get("PATH", ""),
        "AJAIMGR_DB_URL": "postgresql+psycopg:///ajaimgr_test",
        "AJAIMGR_B2_ALLOWED_HOSTS": "b2.example.invalid",
        "AJAIMGR_NEXTCLOUD_UPSTREAM_URL": CLOUD + "/apps/mcp",
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL": CLOUD + "/.well-known/oauth",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL": CLOUD + "/apps/mcp/oauth/authorize",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL": CLOUD + "/apps/mcp/oauth/token",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID": "synthetic-client",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI": ORIGIN + "/admin/governance/oauth/callback",
        "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET": "a" * 64,
        "AJAIMGR_ENABLE_NEXTCLOUD_B2": "true",
        ENABLE_NEXTCLOUD_AWEB_ENV: "true",
        ENABLE_NEXTCLOUD_AWEB_READ_ENV: "true",
        ENV_AWEB_REDIRECT_URI: ORIGIN + "/aweb/nextcloud/oauth/callback",
    }
    script = str(REPO_ROOT / "ops" / "nextcloud" / "preflight.py")

    def run(extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, script],
            env={**base_env, **extra},
            capture_output=True,
            text=True,
            check=False,
        )

    assert run({}).returncode == 0

    enabled = {
        ENV_TEXT_RELEASE_ENABLED: "true",
        ENV_TEXT_RELEASE_SANDBOX_URL: CLOUD,
        ENV_TEXT_RELEASE_COMPANY_ID: "1",
        ENV_TEXT_RELEASE_EMPLOYEE_ID: "2",
        ENV_TEXT_RELEASE_TEST_UID: "secret-uid-canary",
        ENV_TEXT_RELEASE_TOKEN_ID: "3",
    }
    assert run(enabled).returncode == 0

    bad = run(
        {
            **enabled,
            "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL": "https://other.example.invalid/token",
        }
    )
    assert bad.returncode == 1
    assert "sandbox_origin_mismatch" in bad.stderr
    assert "secret-uid-canary" not in bad.stderr
    assert "other.example.invalid" not in bad.stderr

    no_read = run({**enabled, ENABLE_NEXTCLOUD_AWEB_READ_ENV: "false"})
    assert no_read.returncode == 1
    assert ENABLE_NEXTCLOUD_AWEB_READ_ENV in no_read.stderr
