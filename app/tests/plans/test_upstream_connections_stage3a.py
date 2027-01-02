"""Stage 3A PG17 tests: evaluators, persistence errors, recovery & revocation (#245)."""

from __future__ import annotations

import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.api.admin import _bind_channel, _unbind_channel
from app.governance.nextcloud_text_release_gate import (
    TextReleaseGate,
    direct_read_enabled_from_env,
    normalize_https_origin,
    validate_direct_read_env,
)
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.channel_routing import VerifiedBinding
from app.identity.hub_tokens import issue_token
from app.identity.member_lifecycle import disable_member, remove_member
from app.identity.models import EmployeeChannelBinding
from app.plans import read_deliveries, read_handoffs
from app.plans import service as plan_service
from app.plans import upstream_connections as uc
from app.plans.errors import PlanError, ReadHandoffPersistenceError
from app.plans.models import (
    HubRequest,
    NextcloudDirectReadOutcome,
    NextcloudReadHandoff,
    UpstreamOAuthConnection,
)
from app.plans.read_deliveries import DeliveryConsentError
from app.tasks.errors import TaskError
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    _schema,  # noqa: F401 - fixture
    session,  # noqa: F401 - fixture
)
from app.tests.plans.test_migration_0032 import (
    CLIENT_HASH,
    FAKE_ENC_1,
    FAKE_ENC_2,
    SANDBOX_ORIGIN,
    _insert_connection,
    _insert_direct_read_fixture,
    _seed_subject,
)


def _gate_for(subj: dict[str, Any]) -> TextReleaseGate:
    return TextReleaseGate(
        sandbox_url=SANDBOX_ORIGIN,
        company_id=subj["company_id"],
        employee_id=subj["employee_id"],
        test_uid=subj["binding"].external_user_id,
        token_id=subj["token_id"],
    )


def test_direct_read_env_helpers_fail_closed() -> None:
    base = {
        "AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED": "true",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_ENABLED": "true",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_SANDBOX_URL": SANDBOX_ORIGIN,
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_COMPANY_ID": "1",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_EMPLOYEE_ID": "2",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TEST_UID": "synthetic-uid",
        "AJAIMGR_NEXTCLOUD_TEXT_RELEASE_TOKEN_ID": "3",
    }
    assert direct_read_enabled_from_env(base) is True
    assert validate_direct_read_env(base) == (True, 90, None)
    assert validate_direct_read_env({**base, "AJAIMGR_NEXTCLOUD_DIRECT_READ_MAX_DAYS": "91"})[0] is False
    assert validate_direct_read_env({**base, "AJAIMGR_NEXTCLOUD_DIRECT_READ_MAX_DAYS": "0"})[0] is False
    assert validate_direct_read_env({**base, "AJAIMGR_NEXTCLOUD_DIRECT_READ_ENABLED": "false"}) == (False, None, None)
    assert normalize_https_origin("https://sandbox.example.invalid:443/path") == "https://sandbox.example.invalid"
    assert normalize_https_origin("https://sandbox.example.invalid:8443/path") == "https://sandbox.example.invalid:8443"
    assert normalize_https_origin("http://sandbox.example.invalid") is None


def test_persisted_normalized_input_freezes_without_upgrade_on_replay(
    session: Session,  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    base_input = {"mode": "nextcloud_read", "tool": "files_list", "path": "/"}
    first = plan_service.register_or_get_request(
        session,
        company_id=subj["company_id"],
        requester_principal_id=subj["principal_id"],
        requester_employee_id=subj["employee_id"],
        source="hub_mcp",
        source_token_id=subj["token_id"],
        idempotency_key="idem-no-upgrade",
        normalized_input=base_input,
        now=subj["now"],
    )
    assert first.created is True
    assert "direct_read" not in (first.request.normalized_input or {})

    replay = plan_service.register_or_get_request(
        session,
        company_id=subj["company_id"],
        requester_principal_id=subj["principal_id"],
        requester_employee_id=subj["employee_id"],
        source="hub_mcp",
        source_token_id=subj["token_id"],
        idempotency_key="idem-no-upgrade",
        normalized_input=base_input,
        persisted_normalized_input={**base_input, "direct_read": True},
        now=subj["now"],
    )
    assert replay.created is False
    assert replay.request.id == first.request.id
    assert "direct_read" not in (replay.request.normalized_input or {})


def test_three_evaluators_use_real_orm_rows(session: Session) -> None:  # noqa: F811
    subj = _seed_subject(session)
    now = subj["now"]
    gate = _gate_for(subj)
    conn = _insert_connection(session, subj, now=now)
    _, handoff_row, _ = _insert_direct_read_fixture(session, subj)
    assert not hasattr(handoff_row, "service_key")

    # 1. Validity evaluator passes on ACTIVE and ignores status/rv.
    ev = uc.evaluate_connection_validity(
        session,
        conn,
        expected_origin=SANDBOX_ORIGIN,
        expected_client_id_hash=CLIENT_HASH,
        gate=gate,
        now=now + timedelta(seconds=10),
    )
    assert ev.ok is True

    # Gate off on healthy connection -> direct_read_not_eligible, no revocation.
    ev_off = uc.evaluate_connection_validity(
        session,
        conn,
        expected_origin=SANDBOX_ORIGIN,
        expected_client_id_hash=CLIENT_HASH,
        gate=None,
        now=now + timedelta(seconds=10),
    )
    assert ev_off.ok is False and ev_off.reason_code == "direct_read_not_eligible"
    assert ev_off.should_transition_to is None

    # 2. Pinned evaluator checks exact connection_id / status / rotation_version.
    assert uc.evaluate_connection_pinned(
        session,
        conn,
        expected_status="ACTIVE",
        expected_connection_id=conn.connection_id,
        expected_rotation_version=1,
        expected_origin=SANDBOX_ORIGIN,
        expected_client_id_hash=CLIENT_HASH,
        gate=gate,
        now=now + timedelta(seconds=10),
    ).ok is True
    assert uc.evaluate_connection_pinned(
        session,
        conn,
        expected_status="ACTIVE",
        expected_connection_id=conn.connection_id,
        expected_rotation_version=2,
        expected_origin=SANDBOX_ORIGIN,
        expected_client_id_hash=CLIENT_HASH,
        gate=gate,
        now=now + timedelta(seconds=10),
    ).ok is False

    # 3. Final delivery evaluator allows legal same-connection rotation.
    assert uc.evaluate_final_delivery_authorization(
        session,
        conn,
        expected_connection_id=conn.connection_id,
        handoff_row=handoff_row,
        expected_origin=SANDBOX_ORIGIN,
        expected_client_id_hash=CLIENT_HASH,
        gate=gate,
        now=now + timedelta(seconds=10),
    ).ok is True
    uc.begin_refresh_fence(
        session,
        connection_id=conn.connection_id,
        expected_rotation_version=1,
        now=now + timedelta(seconds=11),
    )
    session.refresh(conn)
    fenced_ev = uc.evaluate_final_delivery_authorization(
        session,
        conn,
        expected_connection_id=conn.connection_id,
        handoff_row=handoff_row,
        expected_origin=SANDBOX_ORIGIN,
        expected_client_id_hash=CLIENT_HASH,
        gate=gate,
        now=now + timedelta(seconds=12),
    )
    assert not fenced_ev.ok
    assert fenced_ev.reason_code == "authorization_revoked_before_delivery"

    uc.complete_refresh_success(
        session,
        connection_id=conn.connection_id,
        expected_rotation_version=2,
        expected_refresh_seq=0,
        access_token_enc=FAKE_ENC_2,
        refresh_token_enc=FAKE_ENC_1,
        access_expires_at=now + timedelta(hours=2),
        refresh_expires_at=now + timedelta(days=30),
        granted_scope="files.read",
        key_version=1,
        now=now + timedelta(seconds=13),
    )
    session.refresh(conn)
    assert uc.evaluate_final_delivery_authorization(
        session,
        conn,
        expected_connection_id=conn.connection_id,
        handoff_row=handoff_row,
        expected_origin=SANDBOX_ORIGIN,
        expected_client_id_hash=CLIENT_HASH,
        gate=gate,
        now=now + timedelta(seconds=14),
    ).ok is True


def test_is_expired_accepts_real_orm_boundaries(session: Session) -> None:  # noqa: F811
    subj = _seed_subject(session)
    _, handoff_row, _ = _insert_direct_read_fixture(
        session, subj, req_status="in_progress", handoff_status="PENDING"
    )
    deadline = handoff_row.expires_at
    assert read_handoffs.is_expired(handoff_row, deadline - timedelta(seconds=1)) is False
    assert read_handoffs.is_expired(handoff_row, deadline) is True
    assert read_handoffs.is_expired(handoff_row, deadline + timedelta(seconds=1)) is True


def test_binding_and_claim_db_errors_are_distinct_and_scrubbed(
    session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    now = subj["now"]
    binding: EmployeeChannelBinding = subj["binding"]
    _, handoff_row, _ = _insert_direct_read_fixture(
        session, subj, req_status="in_progress", handoff_status="PENDING"
    )
    actor = resolve_employee_principal(session, subj["employee_id"])
    verified = VerifiedBinding(
        binding_id=binding.id,
        external_user_id=binding.external_user_id,
        verified_at=binding.verified_at,
    )

    # _binding() DB error -> scrubbed ReadHandoffPersistenceError("binding_lookup_failed").
    real_scalar = session.scalar
    secret_marker = f"binding_id={binding.id}-secret-driver-detail"

    def fail_binding_scalar(stmt: Any, *args: Any, **kwargs: Any) -> Any:
        if "employee_channel_bindings" in str(stmt):
            raise OperationalError(secret_marker, {}, Exception(secret_marker))
        return real_scalar(stmt, *args, **kwargs)

    monkeypatch.setattr(session, "scalar", fail_binding_scalar)
    with pytest.raises(ReadHandoffPersistenceError) as exc_info:
        read_handoffs.claim(
            session,
            handoff_id=handoff_row.handoff_id,
            actor=actor,
            binding=verified,
            now=now,
        )
    assert exc_info.value.reason_code == "binding_lookup_failed"
    assert isinstance(exc_info.value, PlanError)
    assert secret_marker not in str(exc_info.value)

    # Track 2 compatibility: record_approved scrubs ReadHandoffPersistenceError to 403.
    monkeypatch.setattr(session, "scalar", real_scalar)
    _, done_handoff, _ = _insert_direct_read_fixture(session, subj)

    def raise_binding_persistence(*args: Any, **kwargs: Any) -> Any:
        raise ReadHandoffPersistenceError(
            "binding_lookup_failed", "channel binding check failed"
        )

    monkeypatch.setattr(read_handoffs, "_binding", raise_binding_persistence)
    with pytest.raises(DeliveryConsentError) as consent_exc:
        read_deliveries.record_approved(
            session,
            handoff_id=done_handoff.handoff_id,
            payload_kind="files_list",
            payload={"service": "nextcloud_mcp", "path": "/", "text": "ok"},
            content_bytes=40,
            gate=_gate_for(subj),
            now=now,
        )
    assert consent_exc.value.status_code == 403
    assert consent_exc.value.code == "consent_denied"
    assert secret_marker not in str(consent_exc.value)
    monkeypatch.undo()

    # Real missing/mismatched binding still raises TaskError("identity_unverified").
    bad_verified = VerifiedBinding(
        binding_id=binding.id,
        external_user_id="wrong-uid",
        verified_at=binding.verified_at,
    )
    with pytest.raises(TaskError) as id_exc:
        read_handoffs.claim(
            session,
            handoff_id=handoff_row.handoff_id,
            actor=actor,
            binding=bad_verified,
            now=now,
        )
    assert id_exc.value.reason_code == "identity_unverified"

    # claim() flush() DB error -> scrubbed ReadHandoffPersistenceError("claim_persistence_failed").
    real_flush = session.flush

    def fail_flush() -> None:
        if handoff_row.status == "CLAIMED":
            raise OperationalError(
                "driver-flush-secret", {}, Exception("driver-flush-secret")
            )
        real_flush()

    monkeypatch.setattr(session, "flush", fail_flush)
    with pytest.raises(ReadHandoffPersistenceError) as flush_exc:
        read_handoffs.claim(
            session,
            handoff_id=handoff_row.handoff_id,
            actor=actor,
            binding=verified,
            now=now,
        )
    assert flush_exc.value.reason_code == "claim_persistence_failed"
    assert "driver-flush-secret" not in str(flush_exc.value)


def test_recover_stale_claimed_converges_both_states_and_skips_locked(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    now = subj["now"]
    stale_at = now - timedelta(seconds=200)
    req_in_prog, h_in_prog, _ = _insert_direct_read_fixture(
        session,
        subj,
        req_status="in_progress",
        handoff_status="CLAIMED",
        claimed_at=stale_at,
    )
    req_cancelled, h_cancelled, _ = _insert_direct_read_fixture(
        session,
        subj,
        req_status="cancelled",
        handoff_status="CLAIMED",
        claimed_at=stale_at,
    )
    # Non-direct read must be skipped.
    _, h_browser, _ = _insert_direct_read_fixture(
        session,
        subj,
        req_status="in_progress",
        handoff_status="CLAIMED",
        include_direct_read=False,
        claimed_at=stale_at,
    )
    session.commit()

    factory = sessionmaker(bind=engine)
    # Hold lock on req_in_prog in a separate connection to verify SKIP LOCKED + cursor.
    with engine.connect() as locker:
        locker.execute(
            select(HubRequest)
            .where(HubRequest.id == req_in_prog.id)
            .with_for_update()
        )
        recovered, next_cursor = read_handoffs.recover_stale_claimed(
            factory, limit=50, now=now
        )
        locker.rollback()

    assert recovered == 1
    assert next_cursor == 0

    with factory() as check:
        assert check.scalar(
            select(NextcloudReadHandoff.reason_code).where(
                NextcloudReadHandoff.handoff_id == h_cancelled.handoff_id
            )
        ) == "read_interrupted_after_cancel"
        assert check.scalar(
            select(HubRequest.status).where(HubRequest.id == req_cancelled.id)
        ) == "cancelled"
        assert check.scalar(
            select(NextcloudDirectReadOutcome.outcome_status).where(
                NextcloudDirectReadOutcome.handoff_id == h_cancelled.handoff_id
            )
        ) == "OUTCOME_UNKNOWN"
        # Locked row stayed CLAIMED; browser row stayed CLAIMED.
        assert check.scalar(
            select(NextcloudReadHandoff.status).where(
                NextcloudReadHandoff.handoff_id == h_in_prog.handoff_id
            )
        ) == "CLAIMED"
        assert check.scalar(
            select(NextcloudReadHandoff.status).where(
                NextcloudReadHandoff.handoff_id == h_browser.handoff_id
            )
        ) == "CLAIMED"

    # Once unlocked, req_in_prog converges cleanly.
    recovered2, cursor2 = read_handoffs.recover_stale_claimed(factory, limit=50, now=now)
    assert recovered2 == 1 and cursor2 == 0
    with factory() as check:
        assert check.scalar(
            select(NextcloudReadHandoff.reason_code).where(
                NextcloudReadHandoff.handoff_id == h_in_prog.handoff_id
            )
        ) == "read_interrupted_timeout"
        assert check.scalar(
            select(HubRequest.status).where(HubRequest.id == req_in_prog.id)
        ) == "failed"


def test_same_txn_revocation_on_disable_remove_bind_and_unbind(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    # 1. disable_member revokes connection & nulls ciphertexts in same txn.
    subj = _seed_subject(session)
    conn = _insert_connection(session, subj)
    admin = Principal(employee_id=subj["admin_id"], company_id=subj["company_id"])
    session.commit()
    disable_member(
        session,
        principal=admin,
        employee_id=subj["employee_id"],
        reason="security review",
        now=subj["now"] + timedelta(seconds=5),
    )
    session.commit()
    session.refresh(conn)
    assert conn.status == "REVOKED"
    assert conn.revoked_reason == "member_deactivated"
    assert conn.access_token_enc is None and conn.refresh_token_enc is None

    # 2. admin._bind_channel adding a 2nd active nextcloud binding revokes connection.
    from app.tests.conftest import reset_business_state, seed_permission_catalog_if_schema_present

    session.rollback()
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    session.expunge_all()
    subj2 = _seed_subject(session)
    conn2 = _insert_connection(session, subj2)
    admin2 = Principal(employee_id=subj2["admin_id"], company_id=subj2["company_id"])
    session.commit()
    resp = _bind_channel(
        session,
        admin2,
        employee_id=str(subj2["employee_id"]),
        channel_type="nextcloud",
        external_user_id="second-synthetic-uid",
        request_id="req-bind-2",
    )
    assert resp.status_code == 303
    session.refresh(conn2)
    assert conn2.status == "REVOKED"
    assert conn2.revoked_reason == "channel_binding_changed"
    assert conn2.access_token_enc is None and conn2.refresh_token_enc is None

    # 3. admin._unbind_channel revokes connection matching unbound binding.
    session.rollback()
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    session.expunge_all()
    subj3 = _seed_subject(session)
    conn3 = _insert_connection(session, subj3)
    admin3 = Principal(employee_id=subj3["admin_id"], company_id=subj3["company_id"])
    session.commit()
    resp3 = _unbind_channel(
        session,
        admin3,
        binding_id=str(subj3["binding"].id),
        request_id="req-unbind",
    )
    assert resp3.status_code == 303
    session.refresh(conn3)
    assert conn3.status == "REVOKED"
    assert conn3.revoked_reason == "channel_binding_revoked"
    assert conn3.access_token_enc is None and conn3.refresh_token_enc is None

    # 4. remove_member revokes connection with reason='member_removed'.
    session.rollback()
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    session.expunge_all()
    subj4 = _seed_subject(session)
    conn4 = _insert_connection(session, subj4)
    admin4 = Principal(employee_id=subj4["admin_id"], company_id=subj4["company_id"])
    emp_no = subj4["employee_no"]
    session.commit()
    remove_member(
        session,
        principal=admin4,
        employee_id=subj4["employee_id"],
        reason="offboarding",
        confirm_employee_no=emp_no,
        now=subj4["now"] + timedelta(seconds=5),
    )
    session.commit()
    session.refresh(conn4)
    assert conn4.status == "REVOKED"
    assert conn4.revoked_reason == "member_removed"
    assert conn4.access_token_enc is None and conn4.refresh_token_enc is None


def test_concurrent_disable_and_second_binding_no_deadlock(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    conn = _insert_connection(session, subj)
    conn_id = conn.id
    admin = Principal(employee_id=subj["admin_id"], company_id=subj["company_id"])
    session.commit()
    session.rollback()
    factory = sessionmaker(bind=engine)
    barrier = threading.Barrier(2)

    def run_disable() -> None:
        with factory() as s:
            barrier.wait(timeout=5)
            disable_member(
                s,
                principal=admin,
                employee_id=subj["employee_id"],
                reason="concurrent disable",
                now=subj["now"] + timedelta(seconds=10),
            )
            s.commit()

    def run_bind_second() -> int:
        with factory() as s:
            barrier.wait(timeout=5)
            r = _bind_channel(
                s,
                admin,
                employee_id=str(subj["employee_id"]),
                channel_type="nextcloud",
                external_user_id=f"second-{secrets.token_hex(4)}",
                request_id="req-conc-bind",
            )
            return r.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_dis = pool.submit(run_disable)
        f_bind = pool.submit(run_bind_second)
        f_dis.result(timeout=15)
        bind_status = f_bind.result(timeout=15)

    assert bind_status in (303, 409)
    with factory() as check:
        row = check.get(UpstreamOAuthConnection, conn_id)
        assert row is not None and row.status == "REVOKED"
        assert row.access_token_enc is None and row.refresh_token_enc is None
