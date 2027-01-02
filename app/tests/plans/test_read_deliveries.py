"""Core data-layer tests for ``app.plans.read_deliveries`` (#245)."""

from __future__ import annotations

import ast
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import DispatchCapability
from app.governance.nextcloud_text_release_gate import TextReleaseGate
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans import read_deliveries, read_handoffs
from app.plans.errors import PlanError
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
from app.plans.read_deliveries import (
    DeliveryConsentError,
    consent_expires_at,
    delivery_expires_at,
    load_by_handoff,
    purge_expired,
    record_approved,
    record_declined,
    record_refused,
)
from app.tasks.models import Task
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    _body,
    _schema,  # noqa: F401 - fixture
    _submit,
    session,  # noqa: F401 - fixture
)
from app.tests.mcp.test_nextcloud_hub_relay_flow import (
    ORIGIN,
    _hub_and_relay,
    _open_relay,
)

SANDBOX = "https://sandbox.example.invalid:8443"
SAMPLE_PAYLOAD: dict[str, Any] = {
    "service": "nextcloud_mcp",
    "items": [],
    "duplicate_names": [],
    "truncated": False,
    "source_truncated": False,
}
SAMPLE_BYTES = len(
    json.dumps(SAMPLE_PAYLOAD, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
)


def _setup_completed_ro(
    engine: Engine,
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    *,
    key: str = "nc-rd-flow",
    scopes: tuple[str, ...] = ("hub.read",),
) -> tuple[str, datetime, TextReleaseGate, int, int, int]:
    monkeypatch.setenv("AJAIMGR_ENABLE_NEXTCLOUD_AWEB_READ", "true")
    with _hub_and_relay(engine, session, monkeypatch) as (
        hub,
        browser,
        _issued,
        _upstream,
        _access_token,
    ):
        configure_nextcloud_relay(
            NextcloudRelayConfig(enabled=True, base_url=ORIGIN, read_enabled=True)
        )
        company_id, employee_id, admin_id = session.execute(
            text(
                "SELECT company_id, employee_id, issued_by_employee_id "
                "FROM hub_tokens LIMIT 1"
            )
        ).one()
        ro_token = issue_token(
            session,
            principal=Principal(employee_id=admin_id, company_id=company_id),
            employee_id=employee_id,
            scopes=scopes,
            ttl=3600,
        )
        session.commit()
        resp = _submit(hub, ro_token, _body(key, tool="nextcloud.files.list"))
        assert resp.status_code == 200, resp.text
        handoff_id = resp.json()["read"]["handoff_id"]
        opened = _open_relay(browser, resp.json()["read"]["url"])
        assert opened.headers["X-AgentMgr-AWeb-Result"] == "completed", opened.text

    handoff = session.scalar(
        select(NextcloudReadHandoff)
        .where(NextcloudReadHandoff.handoff_id == handoff_id)
        .execution_options(populate_existing=True)
    )
    assert handoff is not None and handoff.settled_at is not None
    binding = session.get(EmployeeChannelBinding, handoff.read_binding_id)
    assert binding is not None
    gate = TextReleaseGate(
        sandbox_url=SANDBOX,
        company_id=company_id,
        employee_id=employee_id,
        test_uid=binding.external_user_id,
        token_id=ro_token.token_id,
    )
    settled_at = handoff.settled_at.replace(tzinfo=UTC) if handoff.settled_at.tzinfo is None else handoff.settled_at
    session.commit()
    return handoff_id, settled_at, gate, company_id, employee_id, admin_id


def test_read_deliveries_q2_static_import_guard() -> None:
    src = Path(__file__).resolve().parents[2] / "plans" / "read_deliveries.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    forbidden = (
        "app.integrations",
        "app.tasks.connectors",
        "app.api",
        "app.governance.nextcloud_policy",
        "app.governance.nextcloud_catalog",
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(forbidden), alias.name
                assert alias.name != "importlib", alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden), node.module
            assert node.module != "importlib", node.module
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                raise AssertionError("dynamic __import__ forbidden in read_deliveries.py")


def test_read_handoff_snapshot_exposes_settled_at_only_not_binding_evidence(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at, _gate, _cid, _eid, _aid = _setup_completed_ro(
        engine, session, monkeypatch
    )
    snap = read_handoffs.load(session, handoff_id)
    assert snap is not None
    assert snap.settled_at == settled_at
    assert not hasattr(snap, "read_binding_id")
    assert not hasattr(snap, "read_binding_verified_at")
    assert not hasattr(snap, "read_binding_digest")


def test_record_refused_and_error_scrubbing(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at, _gate, _cid, _eid, _aid = _setup_completed_ro(
        engine, session, monkeypatch
    )
    with pytest.raises(PlanError):
        record_refused(
            session,
            handoff_id=handoff_id,
            payload_kind="files_list",
            reason_code="not_a_registered_code",
            now=settled_at,
        )

    delivery = record_refused(
        session,
        handoff_id=handoff_id,
        payload_kind="files_list",
        reason_code="unsupported_mime",
        now=settled_at,
    )
    session.commit()
    assert delivery.status == "REFUSED"
    assert delivery.payload is None
    assert delivery.content_bytes == 0
    assert delivery.reason_code == "unsupported_mime"
    assert delivery.expires_at is None
    assert delivery.purged_at is None

    canary = "SENSITIVE_CANARY_TOKEN_XYZ"
    orig_flush = session.flush

    def boom(*args: Any, **kwargs: Any) -> None:
        raise OperationalError(f"stmt {canary}", {}, Exception(canary))

    monkeypatch.setattr(session, "flush", boom)
    with pytest.raises(PlanError) as exc_info:
        record_refused(
            session,
            handoff_id=handoff_id,
            payload_kind="files_list",
            reason_code="unsupported_mime",
            now=settled_at,
        )
    assert canary not in str(exc_info.value)
    monkeypatch.setattr(session, "flush", orig_flush)


def test_record_approved_clamps_clock_skew_and_caps_total_window(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at, gate, _cid, _eid, _aid = _setup_completed_ro(
        engine, session, monkeypatch
    )
    skewed_now = settled_at - timedelta(seconds=2)
    delivery = record_approved(
        session,
        handoff_id=handoff_id,
        payload_kind="files_list",
        payload=SAMPLE_PAYLOAD,
        content_bytes=SAMPLE_BYTES,
        gate=gate,
        now=skewed_now,
    )
    session.commit()
    assert delivery.status == "AVAILABLE"
    assert delivery.created_at == settled_at
    assert delivery.expires_at == delivery_expires_at(settled_at)
    assert delivery.expires_at == settled_at + timedelta(seconds=300)
    assert delivery.payload == SAMPLE_PAYLOAD
    assert delivery.content_bytes == SAMPLE_BYTES
    assert load_by_handoff(session, handoff_id) == delivery

    # Check (j): second approve rejected because row already exists.
    with pytest.raises(DeliveryConsentError) as exc_info:
        record_approved(
            session,
            handoff_id=handoff_id,
            payload_kind="files_list",
            payload=SAMPLE_PAYLOAD,
            content_bytes=SAMPLE_BYTES,
            gate=gate,
            now=settled_at + timedelta(seconds=5),
        )
    assert (exc_info.value.status_code, exc_info.value.code) == (403, "consent_denied")


def test_record_approved_enforces_all_ten_checks(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at, gate, company_id, employee_id, admin_id = _setup_completed_ro(
        engine, session, monkeypatch
    )
    now = settled_at + timedelta(seconds=10)

    # (a) Expired consent window.
    with pytest.raises(DeliveryConsentError) as exc:
        record_approved(
            session,
            handoff_id=handoff_id,
            payload_kind="files_list",
            payload=SAMPLE_PAYLOAD,
            content_bytes=SAMPLE_BYTES,
            gate=gate,
            now=consent_expires_at(settled_at),
        )
    assert (exc.value.status_code, exc.value.code) == (410, "consent_expired")

    # (b) payload_kind mismatch.
    with pytest.raises(DeliveryConsentError) as exc:
        record_approved(
            session,
            handoff_id=handoff_id,
            payload_kind="files_read",
            payload=SAMPLE_PAYLOAD,
            content_bytes=SAMPLE_BYTES,
            gate=gate,
            now=now,
        )
    assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")

    # (c) Defensive cancelled request check.
    with session.begin_nested() as sp:
        session.execute(update(HubRequest).values(status="cancelled"))
        with pytest.raises(DeliveryConsentError) as exc:
            record_approved(
                session,
                handoff_id=handoff_id,
                payload_kind="files_list",
                payload=SAMPLE_PAYLOAD,
                content_bytes=SAMPLE_BYTES,
                gate=gate,
                now=now,
            )
        assert (exc.value.status_code, exc.value.code) == (409, "request_cancelled")
        sp.rollback()

    # (d) Missing gate.
    with pytest.raises(DeliveryConsentError) as exc:
        record_approved(
            session,
            handoff_id=handoff_id,
            payload_kind="files_list",
            payload=SAMPLE_PAYLOAD,
            content_bytes=SAMPLE_BYTES,
            gate=None,
            now=now,
        )
    assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")

    # (e) Inactive employee.
    with session.begin_nested() as sp:
        session.execute(
            update(Employee).where(Employee.id == employee_id).values(status="inactive")
        )
        with pytest.raises(DeliveryConsentError) as exc:
            record_approved(
                session,
                handoff_id=handoff_id,
                payload_kind="files_list",
                payload=SAMPLE_PAYLOAD,
                content_bytes=SAMPLE_BYTES,
                gate=gate,
                now=now,
            )
        assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")
        sp.rollback()

    # (f) Revoked dedicated token and mismatched peer token_id.
    peer_gate = TextReleaseGate(
        sandbox_url=gate.sandbox_url,
        company_id=gate.company_id,
        employee_id=gate.employee_id,
        test_uid=gate.test_uid,
        token_id=gate.token_id + 999,
    )
    with pytest.raises(DeliveryConsentError) as exc:
        record_approved(
            session,
            handoff_id=handoff_id,
            payload_kind="files_list",
            payload=SAMPLE_PAYLOAD,
            content_bytes=SAMPLE_BYTES,
            gate=peer_gate,
            now=now,
        )
    assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")

    with session.begin_nested() as sp:
        revoke_token(
            session,
            principal=Principal(employee_id=admin_id, company_id=company_id),
            token_id=gate.token_id,
            reason="test_revoked",
            now=now,
        )
        with pytest.raises(DeliveryConsentError) as exc:
            record_approved(
                session,
                handoff_id=handoff_id,
                payload_kind="files_list",
                payload=SAMPLE_PAYLOAD,
                content_bytes=SAMPLE_BYTES,
                gate=gate,
                now=now,
            )
        assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")
        sp.rollback()

    # (g) Second active binding breaks sole binding rule.
    with session.begin_nested() as sp:
        session.add(
            EmployeeChannelBinding(
                employee_id=employee_id,
                channel_type="nextcloud",
                external_user_id="second-uid",
                verified_at=now,
                status="active",
            )
        )
        session.flush()
        with pytest.raises(DeliveryConsentError) as exc:
            record_approved(
                session,
                handoff_id=handoff_id,
                payload_kind="files_list",
                payload=SAMPLE_PAYLOAD,
                content_bytes=SAMPLE_BYTES,
                gate=gate,
                now=now,
            )
        assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")
        sp.rollback()

    # (h) Capability no longer PUBLISHED.
    with session.begin_nested() as sp:
        handoff_row = session.scalar(
            select(NextcloudReadHandoff).where(
                NextcloudReadHandoff.handoff_id == handoff_id
            )
        )
        session.execute(
            update(DispatchCapability)
            .where(DispatchCapability.id == handoff_row.capability_row_id)
            .values(
                lifecycle_status="SUSPENDED",
                suspension_reason="test",
                suspended_at=now,
            )
        )
        with pytest.raises(DeliveryConsentError) as exc:
            record_approved(
                session,
                handoff_id=handoff_id,
                payload_kind="files_list",
                payload=SAMPLE_PAYLOAD,
                content_bytes=SAMPLE_BYTES,
                gate=gate,
                now=now,
            )
        assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")
        sp.rollback()

    # (i) Policy removed/disabled refuses approve.
    with session.begin_nested() as sp:
        session.execute(text("UPDATE governance_policy_versions SET status = 'retired'"))
        with pytest.raises(DeliveryConsentError) as exc:
            record_approved(
                session,
                handoff_id=handoff_id,
                payload_kind="files_list",
                payload=SAMPLE_PAYLOAD,
                content_bytes=SAMPLE_BYTES,
                gate=gate,
                now=now,
            )
        assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")
        sp.rollback()


def test_record_approved_rejects_wider_scope_token(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at, gate, _cid, _eid, _aid = _setup_completed_ro(
        engine,
        session,
        monkeypatch,
        key="nc-rd-wider-scope",
        scopes=("hub.read", "hub.write"),
    )
    with pytest.raises(DeliveryConsentError) as exc:
        record_approved(
            session,
            handoff_id=handoff_id,
            payload_kind="files_list",
            payload=SAMPLE_PAYLOAD,
            content_bytes=SAMPLE_BYTES,
            gate=gate,
            now=settled_at + timedelta(seconds=5),
        )
    assert (exc.value.status_code, exc.value.code) == (403, "consent_denied")


def test_record_declined_succeeds_without_policy_and_rejects_expired(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at, gate, _cid, _eid, _aid = _setup_completed_ro(
        engine, session, monkeypatch
    )
    # Expired decline refused.
    with pytest.raises(DeliveryConsentError) as exc:
        record_declined(
            session,
            handoff_id=handoff_id,
            payload_kind="files_list",
            gate=gate,
            now=consent_expires_at(settled_at),
        )
    assert (exc.value.status_code, exc.value.code) == (410, "consent_expired")

    # Even with active policy retired, decline subset (a)-(g)(j)+task still succeeds.
    session.execute(text("UPDATE governance_policy_versions SET status = 'retired'"))
    session.commit()
    delivery = record_declined(
        session,
        handoff_id=handoff_id,
        payload_kind="files_list",
        gate=gate,
        now=settled_at + timedelta(seconds=5),
    )
    session.commit()
    assert delivery.status == "DECLINED"
    assert delivery.reason_code == DECLINED_REASON_CODE
    assert delivery.payload is None
    assert delivery.content_bytes == 0


def test_purge_expired_and_invalidated_and_skip_locked(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at, gate, company_id, employee_id, admin_id = _setup_completed_ro(
        engine, session, monkeypatch
    )
    record_approved(
        session,
        handoff_id=handoff_id,
        payload_kind="files_list",
        payload=SAMPLE_PAYLOAD,
        content_bytes=SAMPLE_BYTES,
        gate=gate,
        now=settled_at + timedelta(seconds=5),
    )
    session.commit()

    # Valid row is not purged before expiry.
    assert purge_expired(session, now=settled_at + timedelta(seconds=100)) == 0
    session.commit()

    # Locked row is skipped by SKIP LOCKED sweeper.
    with Session(engine) as holder:
        holder.execute(
            select(NextcloudReadDelivery.id)
            .where(NextcloudReadDelivery.handoff_id == handoff_id)
            .with_for_update()
        )
        with ThreadPoolExecutor(max_workers=1) as pool:
            def run_sweep() -> int:
                with Session(engine) as sweeper:
                    count = purge_expired(
                        sweeper, now=settled_at + timedelta(seconds=301)
                    )
                    sweeper.commit()
                    return count

            assert pool.submit(run_sweep).result(timeout=5) == 0
        holder.commit()

    # Once unlocked, expired row transitions to EXPIRED and payload is cleared.
    assert purge_expired(session, now=settled_at + timedelta(seconds=301)) == 1
    session.commit()
    after = load_by_handoff(session, handoff_id)
    assert after is not None and after.status == "EXPIRED" and after.payload is None
    assert after.purged_at == settled_at + timedelta(seconds=301)


def test_purge_marks_purged_when_token_revoked(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at, gate, company_id, _eid, admin_id = _setup_completed_ro(
        engine, session, monkeypatch
    )
    record_approved(
        session,
        handoff_id=handoff_id,
        payload_kind="files_list",
        payload=SAMPLE_PAYLOAD,
        content_bytes=SAMPLE_BYTES,
        gate=gate,
        now=settled_at + timedelta(seconds=5),
    )
    session.commit()

    revoke_token(
        session,
        principal=Principal(employee_id=admin_id, company_id=company_id),
        token_id=gate.token_id,
        reason="test_revoked",
        now=settled_at + timedelta(seconds=10),
    )
    session.commit()

    assert purge_expired(session, now=settled_at + timedelta(seconds=15)) == 1
    session.commit()
    after = load_by_handoff(session, handoff_id)
    assert after is not None and after.status == "PURGED" and after.payload is None
