"""Stage 3B PG17 tests: B2 encrypted OAuth custody, direct read & fault injection (#245)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.api.entry_security import load_entry_security_config
from app.api.mcp import nextcloud_gateway as b2
from app.governance import nextcloud_tool_contracts
from app.governance.nextcloud_text_release_gate import TextReleaseGate
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding, HubToken
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudCredentials,
    NextcloudMcpAdapter,
    NextcloudUpstreamError,
    ToolCallOutcome,
)
from app.integrations.nextcloud.config import NextcloudAdapterConfig
from app.integrations.nextcloud_b2 import aweb, factory
from app.integrations.nextcloud_b2 import oauth_connection as oc
from app.integrations.nextcloud_b2 import read_relay as rr
from app.integrations.nextcloud_b2.aweb import AWebRejected
from app.plans import read_handoffs
from app.plans import service as plan_service
from app.plans import upstream_connections as uc
from app.plans.errors import ReadHandoffPersistenceError
from app.plans.models import (
    HubRequest,
    NextcloudDirectReadOutcome,
    NextcloudReadHandoff,
    UpstreamOAuthConnectHandoff,
    UpstreamOAuthConnection,
)
from app.security.approval.config import TrustedPageSettings
from app.tasks.connectors import nextcloud as connector
from app.tasks.models import Task, TaskLease
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    _schema,  # noqa: F401 - fixture
    session,  # noqa: F401 - fixture
)
from app.tests.integrations.nextcloud.fake_upstream import (
    SYNTHETIC_UID,
    FakeUpstream,
)
from app.tests.integrations.nextcloud.helpers import make_adapter
from app.tests.mcp.test_nextcloud_hub_relay_flow import (
    CLOUD,
    ORIGIN,
    _hub_and_relay,
)
from app.tests.mcp.test_nextcloud_write_gates import _base_env
from app.tests.plans.test_migration_0032 import (
    CLIENT_HASH,
    FAKE_ENC_1,
    FAKE_ENC_2,
    SANDBOX_ORIGIN,
    _insert_connection,
    _insert_direct_read_fixture,
    _seed_subject,
)

INTERNAL_SECRET = "s" * 40
TEST_KEK_BYTES = bytes(range(1, 33))
TEST_KEK_B64 = base64.b64encode(TEST_KEK_BYTES).decode("ascii")


def _settings(authorize_url: str = f"{SANDBOX_ORIGIN}/apps/mcp/oauth/authorize") -> TrustedPageSettings:
    token_url = authorize_url.replace("/authorize", "/token")
    return TrustedPageSettings(
        authorize_url=authorize_url,
        token_url=token_url,
        client_id="synthetic-client",
        redirect_uri=f"{ORIGIN}{aweb.AWEB_CALLBACK_PATH}",
        session_secret="k" * 40,
    )


def _gate_for(subj: dict[str, Any], sandbox_url: str = SANDBOX_ORIGIN) -> TextReleaseGate:
    return TextReleaseGate(
        sandbox_url=sandbox_url,
        company_id=subj["company_id"],
        employee_id=subj["employee_id"],
        test_uid=subj["binding"].external_user_id,
        token_id=subj["token_id"],
    )


def _make_token_transport(handler: Any) -> httpx2.MockTransport:
    return httpx2.MockTransport(handler)


def _token_ok_body(access: str = "nc-access-new", refresh: str = "nc-refresh-new", expires_in: int = 3600) -> bytes:
    return json.dumps(
        {
            "token_type": "Bearer",
            "access_token": access,
            "refresh_token": refresh,
            "expires_in": expires_in,
            "scope": "mcp",
        }
    ).encode("utf-8")


# -- 1. Track 1/2 _rejected compatibility & browser isolation ----------------


def test_rejected_maps_persistence_error_to_scrubbed_503() -> None:
    secret = "binding_id=999-secret-driver-text"
    err = ReadHandoffPersistenceError("binding_lookup_failed", secret)
    rej = rr._rejected(err)  # noqa: SLF001
    assert rej.status_code == 503
    assert rej.code == "service_unavailable"
    assert secret not in str(rej)
    assert "999" not in str(rej)


def test_browser_relay_rejects_direct_read_handoff(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    _, h_row, _ = _insert_direct_read_fixture(
        session, subj, req_status="in_progress", handoff_status="PENDING"
    )
    session.commit()
    factory_fn = sessionmaker(bind=engine, expire_on_commit=False)
    gw = b2.NextcloudGateway()
    svc = rr.NextcloudReadRelayService(gw, session_factory=factory_fn)
    with pytest.raises(AWebRejected) as exc_info:
        asyncio.run(svc.preflight(handoff_id=h_row.handoff_id))
    assert exc_info.value.status_code == 403
    assert exc_info.value.code == "direct_read_only_handoff"


# -- 2. AES-256-GCM + AAD & KEK validation -----------------------------------


def test_aes_gcm_aad_and_kek_validation() -> None:
    aad = oc.build_token_aad(
        company_id=1,
        employee_id=2,
        service_key="nextcloud",
        connection_id="uoc_" + "a" * 32,
        binding_id=3,
        kind="access",
    )
    blob = oc.encrypt_token(TEST_KEK_BYTES, "secret-token-value", aad=aad)
    assert len(blob) >= 29 and blob[0] == 1
    assert oc.decrypt_token(TEST_KEK_BYTES, blob, aad=aad) == "secret-token-value"
    wrong_aad = oc.build_token_aad(
        company_id=1,
        employee_id=2,
        service_key="nextcloud",
        connection_id="uoc_" + "a" * 32,
        binding_id=3,
        kind="refresh",
    )
    with pytest.raises(oc.TokenDecryptError):
        oc.decrypt_token(TEST_KEK_BYTES, blob, aad=wrong_aad)
    with pytest.raises(oc.TokenKekConfigError):
        oc.parse_token_kek(base64.b64encode(bytes(32)).decode("ascii"))
    with pytest.raises(oc.TokenKekConfigError):
        oc.parse_token_kek("<replace-me>")
    with pytest.raises(oc.TokenKekConfigError):
        oc.parse_token_kek(base64.b64encode(b"short").decode("ascii"))
    assert oc.parse_token_kek(TEST_KEK_B64) == TEST_KEK_BYTES


# -- 3. OAuth connect flow (ncc_...) & internal loopback security ------------


def test_connect_flow_establishes_replaces_and_rejects_mismatch(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_B2", "true")
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_AWEB", "true")
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ", "true")
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL", f"{SANDBOX_ORIGIN}/rm")
    subj = _seed_subject(session)
    gate = _gate_for(subj)
    now = subj["now"]
    existing_conn = _insert_connection(session, subj, now=now)
    ho = UpstreamOAuthConnectHandoff(
        handoff_id=uc.new_connect_handoff_id(),
        company_id=subj["company_id"],
        employee_id=subj["employee_id"],
        requester_principal_id=subj["principal_id"],
        service_key="nextcloud",
        source_token_id=subj["token_id"],
        source_channel_binding_id=None,
        binding_id=subj["binding"].id,
        binding_verified_at=subj["binding"].verified_at,
        status="PENDING",
        expires_at=now + timedelta(minutes=10),
        created_at=now,
    )
    session.add(ho)
    session.commit()

    upstream = FakeUpstream(
        accepted_authorization="Bearer nc-access-connect",
        user_id=subj["binding"].external_user_id,
    )
    adapter = make_adapter(upstream)
    sf = sessionmaker(bind=engine, expire_on_commit=False)
    gw = b2.NextcloudGateway(adapter=adapter)
    conn_svc = oc.NextcloudConnectionService(
        gw,
        settings=_settings(),
        kek=TEST_KEK_BYTES,
        session_factory=sf,
        token_transport=_make_token_transport(
            lambda _req: httpx2.Response(200, content=_token_ok_body("nc-access-connect", "nc-refresh-connect"))
        ),
        gate_loader=lambda: gate,
        max_days_loader=lambda: 90,
    )
    app = factory.create_relay_app(
        settings=_settings(),
        adapter=adapter,
        security_config=load_entry_security_config(
            "b2", env={"AJAIMGR_B2_ALLOWED_HOSTS": "agentmgr.example,127.0.0.1"}
        ),
        session_factory=sf,
        token_transport=_make_token_transport(
            lambda _req: httpx2.Response(200, content=_token_ok_body("nc-access-connect", "nc-refresh-connect"))
        ),
        connect_service=conn_svc,
        internal_direct_read_secret=INTERNAL_SECRET,
        direct_read_enabled_loader=lambda: True,
    )
    browser = TestClient(
        app,
        base_url=ORIGIN,
        client=("127.0.0.1", 50000),
        follow_redirects=False,
    )
    start = browser.get(aweb.aweb_connect_path(ho.handoff_id))
    assert start.status_code == 303
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    cb = browser.get(
        f"{aweb.AWEB_CALLBACK_PATH}?code=authcode&state={state}",
        cookies={aweb.AWEB_FLOW_COOKIE_NAME: start.cookies[aweb.AWEB_FLOW_COOKIE_NAME]},
    )
    assert cb.status_code == 200
    assert cb.headers[aweb.AWEB_RESULT_HEADER] == "connection_established"

    with sf() as check:
        old = check.get(UpstreamOAuthConnection, existing_conn.id)
        assert old is not None and old.status == "REVOKED"
        assert old.revoked_reason == "replaced_by_new_connection"
        assert old.access_token_enc is None and old.refresh_token_enc is None
        new_conn = uc.load_live_connection(
            check, company_id=subj["company_id"], employee_id=subj["employee_id"]
        )
        assert new_conn is not None and new_conn.connection_id != existing_conn.connection_id
        assert new_conn.status == "ACTIVE" and new_conn.refresh_seq == 0

    # Replay fails closed with 410.
    replay = browser.get(aweb.aweb_connect_path(ho.handoff_id))
    assert replay.status_code == 410

    # Internal loopback endpoint rejects bad secret (401), forwarded header (403), bad body (400).
    assert (
        browser.post(
            factory.INTERNAL_DIRECT_READ_PATH,
            json={"handoff_id": "rdh_" + "a" * 16},
            headers={factory.INTERNAL_AUTH_HEADER: "wrong"},
        ).status_code
        == 401
    )
    assert (
        browser.post(
            factory.INTERNAL_DIRECT_READ_PATH,
            json={"handoff_id": "rdh_" + "a" * 16},
            headers={
                factory.INTERNAL_AUTH_HEADER: INTERNAL_SECRET,
                "X-Forwarded-For": "198.51.100.1",
            },
        ).status_code
        == 403
    )
    assert (
        browser.post(
            factory.INTERNAL_DIRECT_READ_PATH,
            json={"handoff_id": "bad"},
            headers={factory.INTERNAL_AUTH_HEADER: INTERNAL_SECRET},
        ).status_code
        == 400
    )


# -- 4. 2-phase write-ahead fence & 5-step priority pipeline -----------------


def test_two_phase_refresh_unsent_ok_rejected_uncertain_and_expired_priority(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    gate = _gate_for(subj)
    now = subj["now"]
    sf = sessionmaker(bind=engine, expire_on_commit=False)
    gw = b2.NextcloudGateway()

    def _seed_conn(cid: str, *, access_exp_delta: timedelta, refresh_exp_delta: timedelta = timedelta(days=30)) -> UpstreamOAuthConnection:
        a_aad = oc.build_token_aad(
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            service_key="nextcloud",
            connection_id=cid,
            binding_id=subj["binding"].id,
            kind="access",
        )
        r_aad = oc.build_token_aad(
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            service_key="nextcloud",
            connection_id=cid,
            binding_id=subj["binding"].id,
            kind="refresh",
        )
        row = _insert_connection(
            session,
            subj,
            now=now,
            connection_id=cid,
            access_token_enc=oc.encrypt_token(TEST_KEK_BYTES, "old-access", aad=a_aad),
            refresh_token_enc=oc.encrypt_token(TEST_KEK_BYTES, "old-refresh", aad=r_aad),
            access_expires_at=now + access_exp_delta,
            refresh_expires_at=now + refresh_exp_delta,
        )
        session.commit()
        return row

    # 1. ConnectError -> unsent restore (ACTIVE, refresh_seq=0, service_unavailable).
    cid1 = uc.new_connection_id()
    c1 = _seed_conn(cid1, access_exp_delta=timedelta(seconds=30))

    def raise_connect(_req: Any) -> Any:
        raise httpx2.ConnectError("refused")

    svc1 = oc.NextcloudConnectionService(
        gw,
        settings=_settings(),
        kek=TEST_KEK_BYTES,
        session_factory=sf,
        token_transport=_make_token_transport(raise_connect),
        gate_loader=lambda: gate,
    )
    r1 = asyncio.run(
        svc1.acquire_access_token(
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            mode="business",
            now=now + timedelta(seconds=1),
        )
    )
    assert r1.status == "service_unavailable"
    with sf() as check:
        row = check.get(UpstreamOAuthConnection, c1.id)
        assert row is not None and row.status == "ACTIVE" and row.refresh_seq == 0 and row.rotation_version == 3

    # 2. 200 OK refresh increments refresh_seq to 1.
    svc2 = oc.NextcloudConnectionService(
        gw,
        settings=_settings(),
        kek=TEST_KEK_BYTES,
        session_factory=sf,
        token_transport=_make_token_transport(
            lambda _req: httpx2.Response(200, content=_token_ok_body("fresh-access", "fresh-refresh"))
        ),
        gate_loader=lambda: gate,
    )
    r2 = asyncio.run(
        svc2.acquire_access_token(
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            mode="business",
            now=now + timedelta(seconds=2),
        )
    )
    assert r2.status == "ok" and r2.access_token == "fresh-access" and r2.refresh_seq == 1

    # 3. force_401 with higher refresh_seq reuses concurrent refresh result.
    r2_reuse = asyncio.run(
        svc2.acquire_access_token(
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            mode="force_401",
            expected_connection_id=cid1,
            expected_rotation_version=3,
            expected_refresh_seq=0,
            now=now + timedelta(seconds=3),
        )
    )
    assert r2_reuse.status == "ok" and r2_reuse.access_token == "fresh-access"

    # 4. ReadTimeout -> REVOKED(refresh_outcome_uncertain).
    def raise_read_timeout(_req: Any) -> Any:
        raise httpx2.ReadTimeout("timeout")

    svc3 = oc.NextcloudConnectionService(
        gw,
        settings=_settings(),
        kek=TEST_KEK_BYTES,
        session_factory=sf,
        token_transport=_make_token_transport(raise_read_timeout),
        gate_loader=lambda: gate,
    )
    r3 = asyncio.run(
        svc3.acquire_access_token(
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            mode="force_401",
            expected_connection_id=cid1,
            expected_rotation_version=5,
            expected_refresh_seq=1,
            now=now + timedelta(seconds=4),
        )
    )
    assert r3.status == "connection_required"
    with sf() as check:
        row = check.get(UpstreamOAuthConnection, c1.id)
        assert row is not None and row.status == "REVOKED"
        assert row.revoked_reason == "refresh_outcome_uncertain"
        assert row.access_token_enc is None

    # 5. REFRESH_UNCERTAIN + expired -> Step 2 beats Step 3 (EXPIRED immediately).
    cid2 = uc.new_connection_id()
    c2 = _seed_conn(cid2, access_exp_delta=timedelta(hours=1), refresh_exp_delta=timedelta(seconds=5))
    uc.begin_refresh_fence(
        session, connection_id=cid2, expected_rotation_version=1, now=now + timedelta(seconds=1)
    )
    session.commit()
    r4 = asyncio.run(
        svc3.acquire_access_token(
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            mode="business",
            now=now + timedelta(seconds=10),
        )
    )
    assert r4.status == "connection_required"
    with sf() as check:
        row = check.get(UpstreamOAuthConnection, c2.id)
        assert row is not None and row.status == "EXPIRED"


# -- 5. pre_send_check aborts tools/call after _notify_initialized -----------


def test_pre_send_check_aborts_tools_call_with_zero_upstream_calls() -> None:
    upstream = FakeUpstream(accepted_authorization="Bearer synthetic-tok")
    adapter = make_adapter(upstream)
    creds = NextcloudCredentials("Bearer synthetic-tok")

    async def abort_before_send() -> None:
        raise connector.ConnectorLocalAbort("connection_revoked")

    with pytest.raises(connector.ConnectorLocalAbort) as exc_info:
        asyncio.run(
            adapter.call_tool(
                "files_list",
                {"path": "/"},
                creds,
                readonly=False,
                pre_send_check=abort_before_send,
            )
        )
    assert exc_info.value.code == "connection_revoked"
    tool_calls = [
        c
        for c in upstream.received
        if isinstance(c.get("body"), (bytes, bytearray))
        and c["body"]
        and json.loads(c["body"]).get("method") == "tools/call"
    ]
    assert len(tool_calls) == 0


# -- 6. 4-way mixed expired lease isolation ----------------------------------


def test_recover_b2_expired_read_leases_isolates_only_direct_read(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    now = subj["now"]
    expired_at = now - timedelta(seconds=60)
    sf = sessionmaker(bind=engine, expire_on_commit=False)

    def _mk_leased_task(*, tool_name: str, read_kind: str | None, handoff_id: str | None, retry_safe: bool) -> tuple[str, int]:
        tid = "task_" + secrets.token_hex(12)
        res: dict[str, Any] = {
            "boundary": connector.B2_BOUNDARY,
            "tool_name": tool_name,
        }
        if read_kind is not None:
            res["read_kind"] = read_kind
        if handoff_id is not None:
            res["direct_read_handoff_id"] = handoff_id
        task = Task(
            task_id=tid,
            idempotency_key="idem_" + secrets.token_hex(12),
            request_hash="sha256:" + "0" * 64,
            correlation_id="corr_" + secrets.token_hex(12),
            company_id=subj["company_id"],
            requester_principal_id=subj["principal_id"],
            requester_employee_id=subj["employee_id"],
            owner_principal_id=subj["principal_id"],
            owner_employee_id=subj["employee_id"],
            owner_account_status="active",
            state="queued",
            attempt=0,
            state_revision=1,
            record_completeness="complete",
            goal={"action": tool_name},
            execution_mode=connector.B2_EXECUTION_MODE,
            dispatch_mode="online",
            policy_set_id="polset_nextcloud",
            retry_safe=retry_safe,
            resource_scope={"data_classifications": ["internal"]},
            result=res,
            created_at=now - timedelta(minutes=5),
            updated_at=now - timedelta(minutes=5),
        )
        session.add(task)
        session.flush()
        lease = TaskLease(
            task_id=tid,
            worker_id="b2pep-test",
            fencing_token=1,
            acquired_at=now - timedelta(minutes=5),
            lease_expires_at=expired_at,
        )
        session.add(lease)
        session.flush()
        return tid, lease.id

    # Track 1 browser read (no read_kind), Track 2 browser read (no direct_read flag),
    # Track 3 direct read, B2 write task (retry_safe=False).
    _, h_t1, _ = _insert_direct_read_fixture(
        session, subj, req_status="in_progress", handoff_status="CLAIMED", include_direct_read=False
    )
    _, h_t2, _ = _insert_direct_read_fixture(
        session, subj, req_status="in_progress", handoff_status="CLAIMED", include_direct_read=False
    )
    _, h_t3, _ = _insert_direct_read_fixture(
        session, subj, req_status="in_progress", handoff_status="CLAIMED", include_direct_read=True
    )
    _t1, l1 = _mk_leased_task(tool_name="files_list", read_kind=None, handoff_id=h_t1.handoff_id, retry_safe=True)
    _t2, l2 = _mk_leased_task(tool_name="files_list", read_kind="nextcloud_direct_read", handoff_id=h_t2.handoff_id, retry_safe=True)
    _t3, l3 = _mk_leased_task(tool_name="files_list", read_kind="nextcloud_direct_read", handoff_id=h_t3.handoff_id, retry_safe=True)
    _tw, lw = _mk_leased_task(tool_name="files_mkdir", read_kind="nextcloud_direct_read", handoff_id=h_t3.handoff_id, retry_safe=False)
    session.commit()

    recovered, next_cursor = connector.recover_b2_expired_read_leases(sf, limit=50, now=now)
    assert recovered == 1 and next_cursor == 0

    with sf() as check:
        assert check.get(TaskLease, l3).released_at is not None  # type: ignore[union-attr]
        for untouched in (l1, l2, lw):
            assert check.get(TaskLease, untouched).released_at is None  # type: ignore[union-attr]


# -- 7. Startup sweep > 50 drifted connections to EOF ------------------------


def test_startup_sweep_cleans_over_50_drifted_connections(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    now = subj["now"]
    # Create 55 different employees each with a drifted connection (> 50 batch size).
    from app.db.models.organization import Employee

    for i in range(55):
        emp = Employee(
            company_id=subj["company_id"],
            employee_no=f"SWEEP-{i:03d}",
            status="active",
        )
        session.add(emp)
        session.flush()
        bind = EmployeeChannelBinding(
            employee_id=emp.id,
            channel_type="nextcloud",
            external_user_id=f"sweep-uid-{i}",
            status="active",
            verified_at=now - timedelta(minutes=5),
        )
        session.add(bind)
        session.flush()
        cid = uc.new_connection_id()
        session.add(
            UpstreamOAuthConnection(
                connection_id=cid,
                company_id=subj["company_id"],
                employee_id=emp.id,
                service_key="nextcloud",
                status="ACTIVE",
                binding_id=bind.id,
                binding_verified_at=bind.verified_at,
                external_user_digest=uc.external_user_digest(cid, bind.external_user_id),
                upstream_origin="https://drifted.example.invalid:8443",
                client_id_hash=CLIENT_HASH,
                granted_scope="files.read",
                key_version=1,
                rotation_version=1,
                refresh_seq=0,
                access_token_enc=FAKE_ENC_1,
                refresh_token_enc=FAKE_ENC_2,
                access_expires_at=now + timedelta(hours=1),
                refresh_expires_at=now + timedelta(days=30),
                authorized_at=now,
                authorized_until=now + timedelta(days=90),
                created_at=now,
                updated_at=now,
            )
        )
    session.commit()

    sf = sessionmaker(bind=engine, expire_on_commit=False)
    gw = b2.NextcloudGateway()
    svc = oc.NextcloudConnectionService(
        gw,
        settings=_settings(),
        kek=TEST_KEK_BYTES,
        session_factory=sf,
        gate_loader=lambda: None,
    )
    cleaned = svc.run_startup_sweep_to_eof(batch_size=50, now=now + timedelta(seconds=10))
    assert cleaned == 55
    with sf() as check:
        remaining = check.scalar(
            select(text("count(*)")).select_from(UpstreamOAuthConnection).where(
                UpstreamOAuthConnection.status == "ACTIVE"
            )
        )
        assert remaining == 0


# -- 8. Full execute_direct_read matrix (D5/D6/D9/D14/D15 + 401 exhaustion) --


def _direct_read_world(
    engine: Engine,
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    *,
    token_handler: Any = None,
    upstream_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_B2", "true")
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_AWEB", "true")
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ", "true")
    monkeypatch.setenv("AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL", f"{CLOUD}/rm")

    with _hub_and_relay(engine, session, monkeypatch) as (
        _hub,
        _browser,
        _issued,
        upstream,
        access_token,
    ):
        company_id, employee_id, admin_id = session.execute(
            text(
                "SELECT company_id, employee_id, issued_by_employee_id "
                "FROM hub_tokens LIMIT 1"
            )
        ).one()
        ro_tok = issue_token(
            session,
            principal=Principal(employee_id=admin_id, company_id=company_id),
            employee_id=employee_id,
            scopes=("hub.read",),
            ttl=3600,
        )
        binding = session.scalar(
            select(EmployeeChannelBinding).where(
                EmployeeChannelBinding.employee_id == employee_id,
                EmployeeChannelBinding.channel_type == "nextcloud",
                EmployeeChannelBinding.status == "active",
            )
        )
        assert binding is not None
        cap = session.scalar(
            select(
                __import__("app.dispatch.catalog.models", fromlist=["DispatchCapability"]).DispatchCapability
            )
            .where(text("upstream_tool_name = 'files_list'"))
            .limit(1)
        )
        assert cap is not None
        now = datetime.now(UTC)
        cid = uc.new_connection_id()
        a_aad = oc.build_token_aad(
            company_id=company_id,
            employee_id=employee_id,
            service_key="nextcloud",
            connection_id=cid,
            binding_id=binding.id,
            kind="access",
        )
        r_aad = oc.build_token_aad(
            company_id=company_id,
            employee_id=employee_id,
            service_key="nextcloud",
            connection_id=cid,
            binding_id=binding.id,
            kind="refresh",
        )
        conn_row = UpstreamOAuthConnection(
            connection_id=cid,
            company_id=company_id,
            employee_id=employee_id,
            service_key="nextcloud",
            status="ACTIVE",
            binding_id=binding.id,
            binding_verified_at=binding.verified_at,
            external_user_digest=uc.external_user_digest(cid, binding.external_user_id),
            upstream_origin=CLOUD,
            client_id_hash=uc.client_id_hash("synthetic-client"),
            granted_scope="mcp",
            key_version=1,
            rotation_version=1,
            refresh_seq=0,
            access_token_enc=oc.encrypt_token(TEST_KEK_BYTES, access_token, aad=a_aad),
            refresh_token_enc=oc.encrypt_token(TEST_KEK_BYTES, "nc-refresh-initial", aad=r_aad),
            access_expires_at=now + timedelta(hours=1),
            refresh_expires_at=now + timedelta(days=30),
            authorized_at=now,
            authorized_until=now + timedelta(days=90),
            created_at=now,
            updated_at=now,
        )
        session.add(conn_row)
        base_input = {"mode": "nextcloud_read", "tool": "files_list"}
        reg = plan_service.register_or_get_request(
            session,
            company_id=company_id,
            requester_principal_id=f"prin_{employee_id:04d}",
            requester_employee_id=employee_id,
            source="hub_mcp",
            source_token_id=ro_tok.token_id,
            idempotency_key=f"dr-{secrets.token_hex(8)}",
            normalized_input=base_input,
            persisted_normalized_input={**base_input, "direct_read": True},
            now=now,
        )
        reg.request.status = "in_progress"
        hid = "rdh_" + secrets.token_hex(16)
        handoff_row = NextcloudReadHandoff(
            handoff_id=hid,
            status="PENDING",
            company_id=company_id,
            request_id=reg.request.id,
            employee_id=employee_id,
            requester_principal_id=f"prin_{employee_id:04d}",
            capability_row_id=cap.id,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            hub_tool_name=cap.hub_tool_name,
            upstream_tool_name="files_list",
            mapping_version=cap.mapping_version,
            arguments={"path": "/"},
            created_at=now,
            expires_at=now + timedelta(seconds=300),
        )
        session.add(handoff_row)
        session.commit()
        gate = TextReleaseGate(
            sandbox_url=CLOUD,
            company_id=company_id,
            employee_id=employee_id,
            test_uid=binding.external_user_id,
            token_id=ro_tok.token_id,
        )
        adapter = make_adapter(upstream)
        orig_tools_call = upstream._tools_call  # noqa: SLF001

        def _valid_files_list_tools_call(
            request: dict[str, Any], response_headers: list[tuple[str, str]]
        ) -> tuple[int, list[tuple[str, str]], bytes]:
            params = request.get("params") or {}
            if params.get("name") == "files_list":
                rows = [
                    {
                        "path": "/docs/report.txt",
                        "name": "report.txt",
                        "isDir": False,
                        "contentType": "text/plain",
                        "size": 42,
                        "mtime": "2027-01-02T10:00:00Z",
                    }
                ]
                result = {
                    "isError": False,
                    "content": [{"type": "text", "text": json.dumps(rows)}],
                }
                return upstream._result_response(  # noqa: SLF001
                    request.get("id"), result, response_headers
                )
            return orig_tools_call(request, response_headers)

        upstream._tools_call = _valid_files_list_tools_call  # noqa: SLF001
        sf = sessionmaker(bind=engine, expire_on_commit=False)
        gw = b2.NextcloudGateway(adapter=adapter)
        settings = _settings(f"{CLOUD}/apps/mcp/oauth/authorize")
        conn_svc = oc.NextcloudConnectionService(
            gw,
            settings=settings,
            kek=TEST_KEK_BYTES,
            session_factory=sf,
            token_transport=_make_token_transport(
                token_handler
                or (lambda _req: httpx2.Response(200, content=_token_ok_body(access_token, "nc-refresh-2")))
            ),
            gate_loader=lambda: gate,
        )
        relay_svc = rr.NextcloudReadRelayService(
            gw, session_factory=sf, gate_loader=lambda: gate
        )
        return {
            "sf": sf,
            "gw": gw,
            "adapter": adapter,
            "upstream": upstream,
            "conn_svc": conn_svc,
            "relay_svc": relay_svc,
            "handoff_id": hid,
            "request_id": reg.request.id,
            "conn_id": cid,
            "conn_pk": conn_row.id,
            "company_id": company_id,
            "employee_id": employee_id,
            "binding": binding,
            "access_token": access_token,
            "gate": gate,
        }


def test_direct_read_happy_path_binding_faults_and_401_exhaustion(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    # 1. Happy path -> RELEASE_COMMITTED + release_candidate.
    w = _direct_read_world(engine, session, monkeypatch)
    res = asyncio.run(
        w["relay_svc"].execute_direct_read(
            w["handoff_id"], connection_service=w["conn_svc"]
        )
    )
    assert res.http_status == 200
    assert res.body["kind"] == "release_candidate"
    assert res.body["connection_id"] == w["conn_id"]
    with w["sf"]() as check:
        outcome = check.scalar(
            select(NextcloudDirectReadOutcome).where(
                NextcloudDirectReadOutcome.handoff_id == w["handoff_id"]
            )
        )
        assert outcome is not None and outcome.outcome_status == "RELEASE_COMMITTED"

    # 2. Phase B _binding() DB error -> D6 (503 service_unavailable, PENDING intact, zero Task).
    from app.tests.conftest import reset_business_state, seed_permission_catalog_if_schema_present

    session.rollback()
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    session.expunge_all()
    w2 = _direct_read_world(engine, session, monkeypatch)
    secret_marker = "binding_id=42-secret-db-err"

    def fail_binding(*args: Any, **kwargs: Any) -> Any:
        raise ReadHandoffPersistenceError("binding_lookup_failed", secret_marker)

    with monkeypatch.context() as mp:
        mp.setattr(read_handoffs, "_binding", fail_binding)
        res_d6 = asyncio.run(
            w2["relay_svc"].execute_direct_read(
                w2["handoff_id"], connection_service=w2["conn_svc"]
            )
        )
    assert res_d6.http_status == 503
    assert res_d6.body["kind"] == "error"
    assert res_d6.body["reason_code"] == "service_unavailable"
    assert res_d6.body["retry_mode"] == "same_key_or_new_key"
    assert secret_marker not in json.dumps(res_d6.body)
    with w2["sf"]() as check:
        h = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w2["handoff_id"]
            )
        )
        assert h is not None and h.status == "PENDING"
        assert h.task_id is None

    # 3. Final Release Txn _binding() DB error -> D15 (ZERO REFUSED ledger written!).
    real_binding = read_handoffs._binding  # noqa: SLF001

    def fail_unlocked_binding(sess: Session, bid: int, *, lock: bool = False) -> Any:
        if not lock:
            raise ReadHandoffPersistenceError("binding_lookup_failed", secret_marker)
        return real_binding(sess, bid, lock=lock)

    with monkeypatch.context() as mp:
        mp.setattr(read_handoffs, "_binding", fail_unlocked_binding)
        res_d15 = asyncio.run(
            w2["relay_svc"].execute_direct_read(
                w2["handoff_id"], connection_service=w2["conn_svc"]
            )
        )
    assert res_d15.http_status == 503
    assert res_d15.body["kind"] == "error"
    assert res_d15.body["reason_code"] == "direct_read_outcome_uncertain"
    assert res_d15.body["retry_mode"] == "check_request_status"
    with w2["sf"]() as check:
        out = check.scalar(
            select(NextcloudDirectReadOutcome).where(
                NextcloudDirectReadOutcome.handoff_id == w2["handoff_id"]
            )
        )
        assert out is None

    # 4. Phase C real 401 exhaustion after refresh -> revoke (cid, rv), handoff=upstream_unauthorized, D9.
    session.rollback()
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    session.expunge_all()
    w3 = _direct_read_world(
        engine,
        session,
        monkeypatch,
        token_handler=lambda _req: httpx2.Response(
            200, content=_token_ok_body("nc-refreshed-still-401", "nc-refresh-2")
        ),
    )
    orig_call_tool = w3["adapter"].call_tool

    async def always_401(*args: Any, **kwargs: Any) -> Any:
        raise NextcloudUpstreamError("upstream_unauthorized", status=401)

    monkeypatch.setattr(w3["adapter"], "call_tool", always_401)
    res_d9 = asyncio.run(
        w3["relay_svc"].execute_direct_read(
            w3["handoff_id"], connection_service=w3["conn_svc"]
        )
    )
    assert res_d9.http_status == 200
    assert res_d9.body == {
        "kind": "connection_required",
        "handoff_failed": True,
        "retry_mode": "new_idempotency_key_required",
    }
    with w3["sf"]() as check:
        h = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w3["handoff_id"]
            )
        )
        assert h is not None and h.status == "FAILED"
        assert h.reason_code == "upstream_unauthorized"
        c = check.get(UpstreamOAuthConnection, w3["conn_pk"])
        assert c is not None and c.status == "REVOKED"
        assert c.revoked_reason == "upstream_token_rejected_after_refresh"
        assert c.access_token_enc is None
    monkeypatch.setattr(w3["adapter"], "call_tool", orig_call_tool)
    monkeypatch.undo()


def test_preflight_validates_direct_read_and_allowed_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ops.nextcloud.preflight as preflight

    env = {
        "AJAIMGR_DB_URL": "postgresql+psycopg://user:pass@127.0.0.1:5432/db",
        "AJAIMGR_B2_ALLOWED_HOSTS": "127.0.0.1:18092",
        "AJAIMGR_NEXTCLOUD_UPSTREAM_URL": f"{CLOUD}/apps/mcp",
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL": f"{CLOUD}/rm",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL": f"{CLOUD}/apps/mcp/oauth/authorize",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL": f"{CLOUD}/apps/mcp/oauth/token",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID": "synthetic-client",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI": f"{ORIGIN}/admin/governance/oauth/callback",
        "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET": "x" * 40,
        "AJAIMGR_ENABLE_NEXTCLOUD_B2": "true",
        "AJAIMGR_ENABLE_NEXTCLOUD_AWEB": "true",
        "AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ": "true",
        "AJAIMGR_NEXTCLOUD_AWEB_OAUTH_REDIRECT_URI": f"{ORIGIN}{aweb.AWEB_CALLBACK_PATH}",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_ENABLED": "true",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_SANDBOX_URL": CLOUD,
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_COMPANY_ID": "1",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_EMPLOYEE_ID": "2",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TEST_UID": "synthetic-uid",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TOKEN_ID": "3",
        "AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED": "true",
        "AJAIMGR_NEXTCLOUD_DIRECT_READ_MAX_DAYS": "90",
        "AJAIMGR_UPSTREAM_TOKEN_KEK": TEST_KEK_B64,
        "AJAIMGR_INTERNAL_DIRECT_READ_SECRET": INTERNAL_SECRET,
        "AJAIMGR_HUB_NEXTCLOUD_DIRECT_READ_URL": "http://127.0.0.1:18092/internal/nextcloud/direct-read",
    }
    monkeypatch.setattr(os, "environ", dict(env))
    assert preflight.main() == 0

    monkeypatch.setenv("AJAIMGR_B2_ALLOWED_HOSTS", "other.example.invalid:9443")
    assert preflight.main() == 1

    monkeypatch.setenv("AJAIMGR_B2_ALLOWED_HOSTS", "127.0.0.1:18092")
    monkeypatch.setenv("AJAIMGR_UPSTREAM_TOKEN_KEK", "<placeholder>")
    assert preflight.main() == 1


# -- 9. Stage 3B fault injection & post-execution auth matrix ----------------


def _reset_world(engine: Engine, session: Session) -> None:
    from app.tests.conftest import (
        reset_business_state,
        seed_permission_catalog_if_schema_present,
    )

    session.rollback()
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    session.expunge_all()


def test_connector_five_state_ownership_fault_injection(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    # (a) prepare_read_call commit fails with OperationalError -> ConnectorPreparationUncertain,
    #     forward() called 0 times, D15 prepare_commit_uncertain.
    w = _direct_read_world(engine, session, monkeypatch)
    forward_calls = 0
    orig_call_tool = w["adapter"].call_tool

    async def counting_call_tool(*args: Any, **kwargs: Any) -> Any:
        nonlocal forward_calls
        forward_calls += 1
        return await orig_call_tool(*args, **kwargs)

    monkeypatch.setattr(w["adapter"], "call_tool", counting_call_tool)
    orig_prepare = connector.prepare_read_call

    def fail_on_next_commit(sess: Session, *args: Any, **kwargs: Any) -> Any:
        prepared = orig_prepare(sess, *args, **kwargs)
        def boom() -> None:
            raise OperationalError("COMMIT", {}, Exception("synthetic commit lost"))
        sess.commit = boom  # type: ignore[method-assign]
        return prepared

    monkeypatch.setattr(connector, "prepare_read_call", fail_on_next_commit)
    res_prep = asyncio.run(
        w["relay_svc"].execute_direct_read(
            w["handoff_id"], connection_service=w["conn_svc"]
        )
    )
    assert res_prep.http_status == 503
    assert res_prep.body["kind"] == "error"
    assert res_prep.body["reason_code"] == "prepare_commit_uncertain"
    assert res_prep.body["retry_mode"] == "check_request_status"
    assert forward_calls == 0

    # (b) CancelledError after settlement_started=True does NOT invoke _record_upstream_error.
    monkeypatch.undo()
    _reset_world(engine, session)
    w2 = _direct_read_world(engine, session, monkeypatch)
    upstream_err_calls = 0
    orig_rec_err = connector._record_upstream_error  # noqa: SLF001

    def spy_rec_err(*args: Any, **kwargs: Any) -> Any:
        nonlocal upstream_err_calls
        upstream_err_calls += 1
        return orig_rec_err(*args, **kwargs)

    def cancel_in_settlement(*args: Any, **kwargs: Any) -> Any:
        raise asyncio.CancelledError("synthetic cancel after forward")

    monkeypatch.setattr(connector, "_record_upstream_error", spy_rec_err)
    monkeypatch.setattr(connector, "_record_tool_outcome", cancel_in_settlement)
    with w2["sf"]() as check:
        req = check.get(HubRequest, w2["request_id"])
        assert req is not None
        emp = check.scalar(select(HubToken).where(HubToken.token_id == req.source_token_id))
        assert emp is not None
        gov = resolve_employee_principal(
            check, employee_id=w2["employee_id"], identity_assurance="verified_signed_token"
        )
        from app.dispatch.catalog.models import DispatchCapability

        h_row = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w2["handoff_id"]
            )
        )
        assert h_row is not None
        cap_row = check.get(DispatchCapability, h_row.capability_row_id)
        assert cap_row is not None
        cap_id = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"

    async def fake_forward() -> ToolCallOutcome:
        return ToolCallOutcome(is_error=False, content=({"type": "text", "text": "[]"},))

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            connector.execute_read_call(
                actor=gov,
                capability=cap_id,
                tool_name="files_list",
                arguments={"path": "/"},
                call_id=connector.new_call_id(),
                config=connector.B2ConnectorConfig(
                    data_classifications=("internal",),
                    governed_bypass_possible=False,
                ),
                forward=fake_forward,
                upstream_version="1.4.0",
                session_factory=w2["sf"],
                settlement_session_factory=w2["sf"],
                seal_arguments=True,
                direct_read_handoff_id=w2["handoff_id"],
            )
        )
    assert upstream_err_calls == 0

    # (c) Settlement commit fails with OperationalError -> D15 direct_read_outcome_uncertain.
    monkeypatch.undo()
    _reset_world(engine, session)
    w3 = _direct_read_world(engine, session, monkeypatch)

    def fail_settle_commit(*args: Any, **kwargs: Any) -> Any:
        raise OperationalError("COMMIT", {}, Exception("synthetic settlement commit lost"))

    monkeypatch.setattr(connector, "_record_tool_outcome", fail_settle_commit)
    res_settle = asyncio.run(
        w3["relay_svc"].execute_direct_read(
            w3["handoff_id"], connection_service=w3["conn_svc"]
        )
    )
    assert res_settle.http_status == 503
    assert res_settle.body["kind"] == "error"
    assert res_settle.body["reason_code"] == "direct_read_outcome_uncertain"
    assert res_settle.body["retry_mode"] == "check_request_status"
    monkeypatch.undo()


def test_phase_b_claim_flush_error_identity_refusal_and_commit_uncertain(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    from app.tasks.errors import TaskError

    # (a) claim() flush() DB error -> D6 (503 service_unavailable, PENDING, zero Task).
    w = _direct_read_world(engine, session, monkeypatch)

    def fail_claim_flush(*args: Any, **kwargs: Any) -> Any:
        raise ReadHandoffPersistenceError("claim_persistence_failed", "flush boom")

    monkeypatch.setattr(read_handoffs, "claim", fail_claim_flush)
    res_a = asyncio.run(
        w["relay_svc"].execute_direct_read(
            w["handoff_id"], connection_service=w["conn_svc"]
        )
    )
    assert res_a.http_status == 503
    assert res_a.body["reason_code"] == "service_unavailable"
    assert res_a.body["retry_mode"] == "same_key_or_new_key"
    assert "flush boom" not in json.dumps(res_a.body)
    with w["sf"]() as check:
        h = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w["handoff_id"]
            )
        )
        assert h is not None and h.status == "PENDING" and h.task_id is None

    # (b) claim() real identity refusal -> D5 (403 identity_unverified, PENDING).
    def fail_claim_identity(*args: Any, **kwargs: Any) -> Any:
        raise TaskError("identity_unverified")

    monkeypatch.setattr(read_handoffs, "claim", fail_claim_identity)
    res_b = asyncio.run(
        w["relay_svc"].execute_direct_read(
            w["handoff_id"], connection_service=w["conn_svc"]
        )
    )
    assert res_b.http_status == 403
    assert res_b.body["reason_code"] == "identity_unverified"
    assert res_b.body["retry_mode"] == "none"

    # (c) Commit-confirmation lost after real claim() -> D15 claim_commit_uncertain,
    #     zero Task, and recover_stale_claimed converges stale CLAIMED handoff.
    monkeypatch.undo()
    _reset_world(engine, session)
    w2 = _direct_read_world(engine, session, monkeypatch)
    real_claim = read_handoffs.claim

    def claim_then_lost_commit(sess: Session, *args: Any, **kwargs: Any) -> Any:
        claimed = real_claim(sess, *args, **kwargs)
        orig_commit = sess.commit

        def commit_and_raise() -> None:
            # Persist CLAIMED just as if the DB committed but the ACK was lost.
            orig_commit()
            raise OperationalError("COMMIT", {}, Exception("ack lost"))

        sess.commit = commit_and_raise  # type: ignore[method-assign]
        return claimed

    monkeypatch.setattr(read_handoffs, "claim", claim_then_lost_commit)
    res_c = asyncio.run(
        w2["relay_svc"].execute_direct_read(
            w2["handoff_id"], connection_service=w2["conn_svc"]
        )
    )
    assert res_c.http_status == 503
    assert res_c.body["reason_code"] == "claim_commit_uncertain"
    assert res_c.body["handoff_failed"] is True
    assert res_c.body["retry_mode"] == "check_request_status"
    with w2["sf"]() as check:
        h = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w2["handoff_id"]
            )
        )
        assert h is not None and h.status == "CLAIMED" and h.task_id is None
        future_now = datetime.now(UTC) + timedelta(seconds=300)
    recovered, _ = read_handoffs.recover_stale_claimed(
        w2["sf"], claimed_timeout_seconds=180, now=future_now
    )
    assert recovered == 1
    with w2["sf"]() as check:
        h = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w2["handoff_id"]
            )
        )
        assert h is not None and h.status == "FAILED"
    monkeypatch.undo()


def test_phase_c_401_exhaustion_after_phase_a_and_concurrent_rotation_safety(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    # (a) Phase A 401 -> refresh once -> Phase C 401 -> no 2nd refresh, conditional revoke, D9.
    refresh_calls = 0

    def counting_token_handler(_req: Any) -> httpx2.Response:
        nonlocal refresh_calls
        refresh_calls += 1
        return httpx2.Response(
            200, content=_token_ok_body("nc-refreshed-phase-a", "nc-refresh-2")
        )

    w = _direct_read_world(
        engine, session, monkeypatch, token_handler=counting_token_handler
    )
    verify_calls = 0
    orig_verify = w["adapter"].verify_identity

    async def first_verify_401(*args: Any, **kwargs: Any) -> Any:
        nonlocal verify_calls
        verify_calls += 1
        if verify_calls == 1:
            raise NextcloudUpstreamError("upstream_unauthorized", status=401)
        return await orig_verify(*args, **kwargs)

    async def tool_401(*args: Any, **kwargs: Any) -> Any:
        raise NextcloudUpstreamError("upstream_unauthorized", status=401)

    monkeypatch.setattr(w["adapter"], "verify_identity", first_verify_401)
    monkeypatch.setattr(w["adapter"], "call_tool", tool_401)
    # FakeUpstream accepts the original token; make it accept the refreshed token too.
    w["upstream"].accepted_authorization = f"Bearer nc-refreshed-phase-a"

    res = asyncio.run(
        w["relay_svc"].execute_direct_read(
            w["handoff_id"], connection_service=w["conn_svc"]
        )
    )
    assert refresh_calls == 1
    assert res.http_status == 200
    assert res.body == {
        "kind": "connection_required",
        "handoff_failed": True,
        "retry_mode": "new_idempotency_key_required",
    }
    with w["sf"]() as check:
        h = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w["handoff_id"]
            )
        )
        assert h is not None and h.status == "FAILED"
        assert h.reason_code == "upstream_unauthorized"
        c = check.get(UpstreamOAuthConnection, w["conn_pk"])
        assert c is not None and c.status == "REVOKED"
        assert c.revoked_reason == "upstream_token_rejected_after_refresh"

    # (b) Concurrent legal rotation bumps rotation_version -> stale revoke returns False.
    monkeypatch.undo()
    _reset_world(engine, session)
    subj = _seed_subject(session)
    now = subj["now"]
    conn = _insert_connection(session, subj, rotation_version=1)
    assert uc.begin_refresh_fence(
        session,
        connection_id=conn.connection_id,
        expected_rotation_version=1,
        now=now + timedelta(seconds=1),
    )
    assert uc.complete_refresh_success(
        session,
        connection_id=conn.connection_id,
        expected_rotation_version=2,
        expected_refresh_seq=0,
        access_token_enc=FAKE_ENC_1,
        refresh_token_enc=FAKE_ENC_2,
        access_expires_at=now + timedelta(hours=1),
        refresh_expires_at=now + timedelta(days=30),
        granted_scope="files.read",
        key_version=1,
        now=now + timedelta(seconds=2),
    )
    session.commit()
    sf = sessionmaker(bind=engine, expire_on_commit=False)
    gw = b2.NextcloudGateway()
    conn_svc = oc.NextcloudConnectionService(
        gw,
        settings=_settings(),
        kek=TEST_KEK_BYTES,
        session_factory=sf,
        gate_loader=lambda: _gate_for(subj),
    )
    assert (
        conn_svc.conditional_revoke_rejected_version(
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            connection_id=conn.connection_id,
            rotation_version=1,
            now=now + timedelta(seconds=3),
        )
        is False
    )
    with sf() as check:
        fresh = check.get(UpstreamOAuthConnection, conn.id)
        assert fresh is not None and fresh.status == "ACTIVE"
        assert fresh.rotation_version == 3


def test_timeout_and_deadline_exceeded_settle_task_timed_out_and_504(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    # (a) upstream_timeout -> Task.state='timed_out', handoff FAILED, req failed, 504.
    w = _direct_read_world(engine, session, monkeypatch)

    async def timeout_tool(*args: Any, **kwargs: Any) -> Any:
        raise NextcloudUpstreamError("upstream_timeout")

    monkeypatch.setattr(w["adapter"], "call_tool", timeout_tool)
    res_a = asyncio.run(
        w["relay_svc"].execute_direct_read(
            w["handoff_id"], connection_service=w["conn_svc"]
        )
    )
    assert res_a.http_status == 504
    assert res_a.body["reason_code"] == "upstream_timeout"
    assert res_a.body["handoff_failed"] is True
    assert res_a.body["retry_mode"] == "new_idempotency_key_required"
    with w["sf"]() as check:
        h = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w["handoff_id"]
            )
        )
        req = check.get(HubRequest, w["request_id"])
        assert h is not None and h.status == "FAILED" and h.reason_code == "upstream_timeout"
        assert h.task_id is not None
        task = check.scalar(select(Task).where(Task.task_id == h.task_id))
        assert task is not None and task.state == "timed_out"
        assert req is not None and req.status == "failed"

    # (b) direct_read_deadline_exceeded -> Task.state='timed_out', handoff FAILED, req failed, 504.
    monkeypatch.undo()
    _reset_world(engine, session)
    w2 = _direct_read_world(engine, session, monkeypatch)

    async def deadline_tool(*args: Any, **kwargs: Any) -> Any:
        raise connector.ConnectorLocalAbort("direct_read_deadline_exceeded")

    monkeypatch.setattr(w2["adapter"], "call_tool", deadline_tool)
    res_b = asyncio.run(
        w2["relay_svc"].execute_direct_read(
            w2["handoff_id"], connection_service=w2["conn_svc"]
        )
    )
    assert res_b.http_status == 504
    assert res_b.body["reason_code"] == "direct_read_deadline_exceeded"
    assert res_b.body["handoff_failed"] is True
    assert res_b.body["retry_mode"] == "new_idempotency_key_required"
    with w2["sf"]() as check:
        h = check.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == w2["handoff_id"]
            )
        )
        req = check.get(HubRequest, w2["request_id"])
        assert (
            h is not None
            and h.status == "FAILED"
            and h.reason_code == "direct_read_deadline_exceeded"
        )
        assert h.task_id is not None
        task = check.scalar(select(Task).where(Task.task_id == h.task_id))
        assert task is not None and task.state == "timed_out"
        assert req is not None and req.status == "failed"
    monkeypatch.undo()


def test_final_release_txn_post_execution_auth_matrix_and_connection_four_states(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    from app.dispatch.catalog.models import DispatchCapability

    def _run_with_post_read_mutation(
        mutate_fn: Any,
    ) -> tuple[rr.DirectReadResult, str, str | None, str | None]:
        _reset_world(engine, session)
        w = _direct_read_world(engine, session, monkeypatch)
        orig_call_tool = w["adapter"].call_tool

        async def call_then_mutate(*args: Any, **kwargs: Any) -> Any:
            out = await orig_call_tool(*args, **kwargs)
            with w["sf"]() as ms:
                mutate_fn(ms, w)
                ms.commit()
            return out

        monkeypatch.setattr(w["adapter"], "call_tool", call_then_mutate)
        res = asyncio.run(
            w["relay_svc"].execute_direct_read(
                w["handoff_id"], connection_service=w["conn_svc"]
            )
        )
        with w["sf"]() as check:
            h = check.scalar(
                select(NextcloudReadHandoff).where(
                    NextcloudReadHandoff.handoff_id == w["handoff_id"]
                )
            )
            outcome = check.scalar(
                select(NextcloudDirectReadOutcome).where(
                    NextcloudDirectReadOutcome.handoff_id == w["handoff_id"]
                )
            )
            return (
                res,
                h.status if h else "",
                outcome.outcome_status if outcome else None,
                outcome.reason_code if outcome else None,
            )

    # 1. Token revoked right after upstream read -> COMPLETED + REFUSED.
    def revoke_token(ms: Session, w: dict[str, Any]) -> None:
        req = ms.get(HubRequest, w["request_id"])
        assert req is not None and req.source_token_id is not None
        tok = ms.get(HubToken, req.source_token_id)
        assert tok is not None
        tok.revoked_at = datetime.now(UTC)
        tok.revocation_reason = "synthetic_post_read_revoke"
        tok.revoked_by_employee_id = tok.issued_by_employee_id

    r1, h1, o1, _ = _run_with_post_read_mutation(revoke_token)
    assert r1.body["kind"] == "refused" and h1 == "COMPLETED" and o1 == "REFUSED"
    monkeypatch.undo()

    # 2. RBAC revoked (EmployeeRole deleted right after read; real _rbac_allows denies
    #    a required permission triple against the reloaded empty effective_permissions)
    #    -> COMPLETED + REFUSED(capability_not_granted).
    real_rbac_allows = rr._rbac_allows  # noqa: SLF001

    def revoke_roles(ms: Session, w: dict[str, Any]) -> None:
        from sqlalchemy import delete

        from app.identity.models import EmployeeRole

        ms.execute(
            delete(EmployeeRole).where(EmployeeRole.employee_id == w["employee_id"])
        )
        monkeypatch.setattr(
            rr,
            "_rbac_allows",
            lambda _req_perms, eff_perms: real_rbac_allows(
                ["nextcloud.files.read"], eff_perms
            ),
        )

    r2, h2, o2, rc2 = _run_with_post_read_mutation(revoke_roles)
    assert r2.body["kind"] == "refused" and h2 == "COMPLETED" and o2 == "REFUSED"
    assert rc2 == "capability_not_granted"
    monkeypatch.undo()

    # 3. Tool contract drifted -> REFUSED(authorization_revoked_before_delivery).
    def drift_contract(_ms: Session, _w: dict[str, Any]) -> None:
        from app.governance.nextcloud_catalog import NextcloudCatalog

        monkeypatch.setattr(
            NextcloudCatalog, "capability_for_tool", lambda _self, _name: None
        )

    r3, h3, o3, rc3 = _run_with_post_read_mutation(drift_contract)
    assert r3.body["kind"] == "refused" and h3 == "COMPLETED" and o3 == "REFUSED"
    assert rc3 == "authorization_revoked_before_delivery"
    monkeypatch.undo()

    # 4. Binding revoked -> REFUSED(identity_unverified).
    def revoke_binding(ms: Session, w: dict[str, Any]) -> None:
        b = ms.scalar(
            select(EmployeeChannelBinding).where(
                EmployeeChannelBinding.employee_id == w["employee_id"],
                EmployeeChannelBinding.channel_type == "nextcloud",
                EmployeeChannelBinding.status == "active",
            )
        )
        assert b is not None
        b.status = "revoked"

    r4, h4, o4, rc4 = _run_with_post_read_mutation(revoke_binding)
    assert r4.body["kind"] == "refused" and h4 == "COMPLETED" and o4 == "REFUSED"
    assert rc4 == "identity_unverified"
    monkeypatch.undo()

    # 5a. Connection REVOKED -> REFUSED(connection_revoked).
    def revoke_conn(ms: Session, w: dict[str, Any]) -> None:
        c = ms.get(UpstreamOAuthConnection, w["conn_pk"])
        assert c is not None
        uc.transition_to_terminal(
            ms,
            connection_id=c.connection_id,
            expected_status="ACTIVE",
            expected_rotation_version=c.rotation_version,
            target_status="REVOKED",
            reason="user_revoked",
            now=max(datetime.now(UTC), c.updated_at, c.authorized_at),
        )

    r5a, h5a, o5a, rc5a = _run_with_post_read_mutation(revoke_conn)
    assert r5a.body["kind"] == "refused" and h5a == "COMPLETED" and o5a == "REFUSED"
    assert rc5a == "connection_revoked"
    monkeypatch.undo()

    # 5b. Connection replaced by new connection_id -> REFUSED (never RELEASE_COMMITTED).
    def replace_conn(ms: Session, w: dict[str, Any]) -> None:
        c = ms.get(UpstreamOAuthConnection, w["conn_pk"])
        assert c is not None
        t = max(datetime.now(UTC), c.updated_at, c.authorized_at)
        uc.transition_to_terminal(
            ms,
            connection_id=c.connection_id,
            expected_status="ACTIVE",
            expected_rotation_version=c.rotation_version,
            target_status="REVOKED",
            reason="replaced_by_new_connection",
            now=t,
        )
        b = ms.get(EmployeeChannelBinding, c.binding_id)
        assert b is not None
        new_cid = uc.new_connection_id()
        ms.add(
            UpstreamOAuthConnection(
                connection_id=new_cid,
                company_id=c.company_id,
                employee_id=c.employee_id,
                service_key="nextcloud",
                status="ACTIVE",
                binding_id=c.binding_id,
                binding_verified_at=c.binding_verified_at,
                external_user_digest=uc.external_user_digest(
                    new_cid, b.external_user_id
                ),
                upstream_origin=c.upstream_origin,
                client_id_hash=c.client_id_hash,
                granted_scope=c.granted_scope,
                key_version=1,
                rotation_version=1,
                refresh_seq=0,
                access_token_enc=FAKE_ENC_1,
                refresh_token_enc=FAKE_ENC_2,
                access_expires_at=t + timedelta(hours=1),
                refresh_expires_at=t + timedelta(days=30),
                authorized_at=t,
                authorized_until=t + timedelta(days=90),
                created_at=t,
                updated_at=t,
            )
        )

    r5b, h5b, o5b, _ = _run_with_post_read_mutation(replace_conn)
    assert r5b.body["kind"] == "refused" and h5b == "COMPLETED" and o5b == "REFUSED"
    monkeypatch.undo()

    # 5c. Connection in REFRESH_UNCERTAIN -> REFUSED (never RELEASE_COMMITTED).
    def mark_uncertain(ms: Session, w: dict[str, Any]) -> None:
        c = ms.get(UpstreamOAuthConnection, w["conn_pk"])
        assert c is not None
        t = max(datetime.now(UTC), c.updated_at, c.authorized_at)
        assert uc.begin_refresh_fence(
            ms,
            connection_id=c.connection_id,
            expected_rotation_version=c.rotation_version,
            now=t,
        )

    r5c, h5c, o5c, _ = _run_with_post_read_mutation(mark_uncertain)
    assert r5c.body["kind"] == "refused" and h5c == "COMPLETED" and o5c == "REFUSED"
    monkeypatch.undo()

    # 5d. Same connection_id legally rotated -> RELEASE_COMMITTED!
    def rotate_conn(ms: Session, w: dict[str, Any]) -> None:
        c = ms.get(UpstreamOAuthConnection, w["conn_pk"])
        assert c is not None
        t = max(datetime.now(UTC), c.updated_at, c.authorized_at)
        orig_rv = c.rotation_version
        orig_seq = c.refresh_seq
        scope = c.granted_scope
        assert uc.begin_refresh_fence(
            ms,
            connection_id=c.connection_id,
            expected_rotation_version=orig_rv,
            now=t,
        )
        assert uc.complete_refresh_success(
            ms,
            connection_id=c.connection_id,
            expected_rotation_version=orig_rv + 1,
            expected_refresh_seq=orig_seq,
            access_token_enc=FAKE_ENC_1,
            refresh_token_enc=FAKE_ENC_2,
            access_expires_at=t + timedelta(hours=1),
            refresh_expires_at=t + timedelta(days=30),
            granted_scope=scope,
            key_version=1,
            now=t + timedelta(seconds=1),
        )

    r5d, h5d, o5d, _ = _run_with_post_read_mutation(rotate_conn)
    assert r5d.body["kind"] == "release_candidate"
    assert h5d == "COMPLETED" and o5d == "RELEASE_COMMITTED"
    monkeypatch.undo()
