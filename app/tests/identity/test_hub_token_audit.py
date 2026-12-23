"""Audit tests for Hub Opaque Tokens: coverage, attribution, zero leak, durability.

Covers the five audit event types, actor attribution, no plaintext/digest in
audit rows / exceptions / logs, rejection audit durability across caller
rollback, deduplication window, audit failure still rejecting, and atomicity of
successful writes with their audit rows.
"""

from __future__ import annotations

import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.identity.authorization import Principal
from app.identity.hub_tokens import (
    AUDIT_ACTION_ISSUED,
    AUDIT_ACTION_REJECTED,
    AUDIT_ACTION_REVOKED,
    AUDIT_ACTION_ROTATED,
    AUDIT_ACTION_USED,
    AUDIT_RESOURCE_TYPE,
    REJECTION_DEDUPE_WINDOW_SECONDS,
    HubTokenRejectedError,
    hash_token,
    issue_token,
    revoke_token,
    rotate_token,
    verify_token,
)
from app.identity.models import HubToken
from app.tests.identity.hub_token_support import (
    BASE_NOW,
    Org,
    alembic_config,
    engine,
    issue,
    org,
)


@pytest.fixture(scope="module", autouse=True)
def _schema(test_db_url: str) -> None:
    command.upgrade(alembic_config(), "head")


def _hub_audit_rows(engine: Engine) -> list[AuditEvent]:
    with Session(engine) as session:
        return list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.resource_type == AUDIT_RESOURCE_TYPE)
                .order_by(AuditEvent.id)
            )
        )


def _serialize(event: AuditEvent) -> str:
    return (
        f"{event.action} {event.resource_type} {event.resource_id} "
        f"{event.request_id} {event.details}"
    )


def _token_count(engine: Engine) -> int:
    with Session(engine) as session:
        return int(session.scalar(select(func.count()).select_from(HubToken)) or 0)


def _reject_count(
    engine: Engine,
    *,
    operation: str,
    reason: str,
    token_id: int | None = None,
    match_token_id: bool = False,
    actor_id: int | None = None,
    match_actor_id: bool = False,
) -> int:
    with Session(engine) as session:
        stmt = select(func.count()).select_from(AuditEvent).where(
            AuditEvent.action == AUDIT_ACTION_REJECTED,
            AuditEvent.resource_type == AUDIT_RESOURCE_TYPE,
            AuditEvent.details["operation"].astext == operation,
            AuditEvent.details["reason"].astext == reason,
        )
        if match_token_id:
            stmt = stmt.where(
                AuditEvent.resource_id.is_(None)
                if token_id is None
                else AuditEvent.resource_id == str(token_id)
            )
        if match_actor_id:
            stmt = stmt.where(
                AuditEvent.actor_id.is_(None)
                if actor_id is None
                else AuditEvent.actor_id == actor_id
            )
        return int(session.scalar(stmt) or 0)


def _verify(
    engine: Engine,
    presented: str,
    *,
    audience: str = "hub",
    now: Any = None,
    request_id: str | None = None,
):
    with Session(engine) as session:
        decision = verify_token(
            session,
            presented_token=presented,
            audience=audience,
            now=now or BASE_NOW + timedelta(seconds=10),
            request_id=request_id,
        )
        session.commit()
        return decision


# --- five event types + actor attribution -------------------------------------


def test_five_audit_events_are_written_with_identifiers_only(
    engine: Engine, org: Org
) -> None:
    issued = issue(
        engine,
        org,
        scopes=["expense.read"],
        ttl=7200,
        now=BASE_NOW,
        request_id="req-issue-audit",
    )
    assert _verify(
        engine, issued.plaintext_token, request_id="req-verify-audit"
    ).allowed is True
    with Session(engine) as session:
        rotated = rotate_token(
            session,
            presented_token=issued.plaintext_token,
            audience="hub",
            now=BASE_NOW + timedelta(seconds=60),
            request_id="req-rotate-audit",
        )
        session.commit()
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=rotated.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=120),
            request_id="req-revoke-audit",
        )
        session.commit()
    denied = _verify(
        engine,
        rotated.plaintext_token,
        now=BASE_NOW + timedelta(seconds=130),
        request_id="req-reject-audit",
    )
    assert denied.allowed is False
    assert denied.reason_code == "revoked"

    rows = [
        row
        for row in _hub_audit_rows(engine)
        if row.resource_id in {str(issued.token_id), str(rotated.token_id)}
    ]
    actions = {row.action for row in rows}
    assert actions == {
        AUDIT_ACTION_ISSUED,
        AUDIT_ACTION_USED,
        AUDIT_ACTION_ROTATED,
        AUDIT_ACTION_REVOKED,
        AUDIT_ACTION_REJECTED,
    }
    by_action: dict[str, list[AuditEvent]] = {}
    for row in rows:
        by_action.setdefault(row.action, []).append(row)

    issued_rows = by_action[AUDIT_ACTION_ISSUED]
    assert len(issued_rows) == 1
    assert issued_rows[0].resource_id == str(issued.token_id)
    assert issued_rows[0].actor_id == org.admin_id
    assert issued_rows[0].request_id == "req-issue-audit"

    used_rows = by_action[AUDIT_ACTION_USED]
    assert len(used_rows) == 1
    assert used_rows[0].resource_id == str(issued.token_id)
    assert used_rows[0].actor_id == org.target_id
    assert used_rows[0].request_id == "req-verify-audit"

    rotated_rows = by_action[AUDIT_ACTION_ROTATED]
    assert len(rotated_rows) == 1
    assert rotated_rows[0].resource_id == str(rotated.token_id)
    assert rotated_rows[0].actor_id == org.target_id
    assert rotated_rows[0].request_id == "req-rotate-audit"
    assert rotated_rows[0].details["rotated_from_token_id"] == issued.token_id
    assert rotated_rows[0].details["token_id"] == rotated.token_id

    revoked_rows = by_action[AUDIT_ACTION_REVOKED]
    assert len(revoked_rows) == 2
    rotation_revoke = next(
        row
        for row in revoked_rows
        if row.details.get("revocation_reason") == "rotated"
    )
    manual_revoke = next(
        row
        for row in revoked_rows
        if row.details.get("revocation_reason") == "manual"
    )
    assert rotation_revoke.resource_id == str(issued.token_id)
    assert rotation_revoke.actor_id == org.target_id
    assert manual_revoke.resource_id == str(rotated.token_id)
    assert manual_revoke.actor_id == org.admin_id
    assert manual_revoke.request_id == "req-revoke-audit"

    rejected_rows = by_action[AUDIT_ACTION_REJECTED]
    assert len(rejected_rows) == 1
    assert rejected_rows[0].resource_id == str(rotated.token_id)
    assert rejected_rows[0].actor_id is None
    assert rejected_rows[0].details["operation"] == "verify"
    assert rejected_rows[0].details["reason"] == "revoked"
    assert rejected_rows[0].request_id == "req-reject-audit"

    secrets_set = {
        issued.plaintext_token,
        hash_token(issued.plaintext_token),
        rotated.plaintext_token,
        hash_token(rotated.plaintext_token),
    }
    for row in rows:
        serialized = _serialize(row)
        for value in secrets_set:
            assert value not in serialized


def test_rejection_audit_actor_attribution(engine: Engine, org: Org) -> None:
    # Issue rejection: verified principal is recorded as actor.
    with pytest.raises(HubTokenRejectedError):
        issue(engine, org, ttl=59)
    issue_rows = [
        row
        for row in _hub_audit_rows(engine)
        if row.action == AUDIT_ACTION_REJECTED
        and row.actor_id == org.admin_id
        and row.details.get("operation") == "issue"
        and row.details.get("reason") == "invalid_ttl"
    ]
    assert len(issue_rows) == 1
    assert issue_rows[0].actor_id == org.admin_id

    # Revoke rejection: verified principal is recorded as actor.
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=issued.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=1),
        )
        session.commit()
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            revoke_token(
                session,
                principal=org.admin,
                token_id=issued.token_id,
                reason="manual",
                now=BASE_NOW + timedelta(seconds=2),
            )
    assert excinfo.value.code == "already_revoked"
    revoke_rows = [
        row
        for row in _hub_audit_rows(engine)
        if row.action == AUDIT_ACTION_REJECTED
        and row.details.get("operation") == "revoke"
        and row.details.get("reason") == "already_revoked"
        and row.resource_id == str(issued.token_id)
    ]
    assert len(revoke_rows) == 1
    assert revoke_rows[0].actor_id == org.admin_id

    # Verify rejection: unauthenticated requester -> actor_id is None, token
    # owner / company only appear as identifier fields in details.
    decision = _verify(
        engine,
        issued.plaintext_token,
        now=BASE_NOW + timedelta(seconds=3),
    )
    assert decision.reason_code == "revoked"
    verify_rows = [
        row
        for row in _hub_audit_rows(engine)
        if row.action == AUDIT_ACTION_REJECTED
        and row.details.get("operation") == "verify"
        and row.details.get("reason") == "revoked"
        and row.resource_id == str(issued.token_id)
    ]
    assert len(verify_rows) == 1
    assert verify_rows[0].actor_id is None
    assert verify_rows[0].details["employee_id"] == org.target_id
    assert verify_rows[0].details["company_id"] == org.company_id

    # Rotation rejection: also unauthenticated -> actor_id None.
    with pytest.raises(HubTokenRejectedError) as rotate_exc:
        with Session(engine) as session:
            rotate_token(
                session,
                presented_token=issued.plaintext_token,
                audience="hub",
                now=BASE_NOW + timedelta(seconds=4),
            )
    assert rotate_exc.value.code == "revoked"
    rotate_rows = [
        row
        for row in _hub_audit_rows(engine)
        if row.action == AUDIT_ACTION_REJECTED
        and row.details.get("operation") == "rotate"
        and row.details.get("reason") == "revoked"
        and row.resource_id == str(issued.token_id)
    ]
    assert len(rotate_rows) == 1
    assert rotate_rows[0].actor_id is None
    assert rotate_rows[0].details["employee_id"] == org.target_id
    assert rotate_rows[0].details["company_id"] == org.company_id


# --- zero plaintext / digest leak across all lifecycle paths ------------------


def test_zero_plaintext_or_digest_across_all_lifecycle_paths(
    engine: Engine,
    org: Org,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    plaintexts: set[str] = set()
    digests: set[str] = set()
    exceptions: list[BaseException] = []

    def remember(value: str) -> str:
        plaintexts.add(value)
        digests.add(hash_token(value))
        return value

    def expect_issue_error(**kwargs: Any) -> None:
        try:
            issue(engine, org, **kwargs)
        except HubTokenRejectedError as exc:
            exceptions.append(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("issue should have been rejected")

    def expect_rotate_error(presented: str, **kwargs: Any) -> None:
        try:
            with Session(engine) as session:
                rotate_token(
                    session,
                    presented_token=presented,
                    audience=kwargs.pop("audience", "hub"),
                    **kwargs,
                )
        except HubTokenRejectedError as exc:
            exceptions.append(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("rotation should have been rejected")

    def expect_revoke_error(principal: Principal, token_id: int, **kwargs: Any) -> None:
        try:
            with Session(engine) as session:
                revoke_token(
                    session,
                    principal=principal,
                    token_id=token_id,
                    reason=kwargs.pop("reason", "manual"),
                    **kwargs,
                )
        except HubTokenRejectedError as exc:
            exceptions.append(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("revocation should have been rejected")

    # --- issue rejections (company active, all employees active initially) ---
    expect_issue_error(principal=org.no_perm)
    expect_issue_error(ttl=59)
    expect_issue_error(scopes=["Bad Scope"])
    expect_issue_error(employee_id=org.target_inactive_id)
    expect_issue_error(employee_id=org.foreign_target_id)
    expect_issue_error(employee_id=2_000_000_333)
    expect_issue_error(
        principal=Principal(org.admin_id, org.other_company_id)
    )
    expect_issue_error(
        principal=Principal(org.inactive_admin_id, org.company_id)
    )
    expect_issue_error(principal=org.suspended_admin)

    # --- issue + verify + rotate success, old token rejection ---------------
    first = issue(engine, org, scopes=["expense.read"], ttl=7200, now=BASE_NOW)
    remember(first.plaintext_token)
    assert _verify(engine, first.plaintext_token).allowed is True

    with Session(engine) as session:
        rotated = rotate_token(
            session,
            presented_token=first.plaintext_token,
            audience="hub",
            scopes=["expense.read"],
            ttl=600,
            now=BASE_NOW + timedelta(seconds=30),
        )
        session.commit()
    remember(rotated.plaintext_token)

    assert _verify(
        engine, first.plaintext_token, now=BASE_NOW + timedelta(seconds=40)
    ).reason_code == "revoked"
    expect_rotate_error(
        first.plaintext_token, now=BASE_NOW + timedelta(seconds=41)
    )
    assert _verify(
        engine, rotated.plaintext_token, now=BASE_NOW + timedelta(seconds=42)
    ).allowed is True

    # --- manual revoke + revoke rejections ----------------------------------
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=rotated.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=50),
        )
        session.commit()
    assert _verify(
        engine, rotated.plaintext_token, now=BASE_NOW + timedelta(seconds=51)
    ).reason_code == "revoked"
    expect_rotate_error(
        rotated.plaintext_token, now=BASE_NOW + timedelta(seconds=52)
    )
    expect_revoke_error(
        org.admin,
        rotated.token_id,
        now=BASE_NOW + timedelta(seconds=53),
    )
    expect_revoke_error(
        org.other_admin,
        rotated.token_id,
        now=BASE_NOW + timedelta(seconds=54),
    )
    expect_revoke_error(
        org.admin,
        rotated.token_id,
        reason="rotated",
        now=BASE_NOW + timedelta(seconds=55),
    )
    expect_revoke_error(
        Principal(org.inactive_admin_id, org.company_id),
        rotated.token_id,
        now=BASE_NOW + timedelta(seconds=56),
    )

    # --- expired token ------------------------------------------------------
    expiring = issue(engine, org, ttl=60, now=BASE_NOW)
    remember(expiring.plaintext_token)
    later = BASE_NOW + timedelta(seconds=60)
    assert _verify(engine, expiring.plaintext_token, now=later).reason_code == "expired"
    expect_rotate_error(expiring.plaintext_token, now=later)
    expect_revoke_error(org.admin, expiring.token_id, now=later)

    # --- audience mismatch --------------------------------------------------
    audience_token = issue(engine, org, ttl=3600, now=BASE_NOW)
    remember(audience_token.plaintext_token)
    assert _verify(
        engine,
        audience_token.plaintext_token,
        audience="other",
        now=BASE_NOW + timedelta(seconds=10),
    ).reason_code == "audience_mismatch"
    expect_rotate_error(
        audience_token.plaintext_token,
        audience="other",
        now=BASE_NOW + timedelta(seconds=10),
    )

    # --- employee inactive --------------------------------------------------
    employee_token = issue(
        engine,
        org,
        employee_id=org.no_perm_id,
        ttl=3600,
        now=BASE_NOW,
    )
    remember(employee_token.plaintext_token)
    with Session(engine) as session:
        employee = session.get(Employee, org.no_perm_id)
        assert employee is not None
        employee.status = "inactive"
        session.commit()
    assert _verify(
        engine, employee_token.plaintext_token, now=BASE_NOW + timedelta(seconds=10)
    ).reason_code == "employee_inactive"
    expect_rotate_error(
        employee_token.plaintext_token, now=BASE_NOW + timedelta(seconds=10)
    )

    # --- company inactive (last, while the company is suspended) ------------
    company_token = issue(engine, org, ttl=3600, now=BASE_NOW)
    remember(company_token.plaintext_token)
    with Session(engine) as session:
        company = session.get(Company, org.company_id)
        assert company is not None
        company.status = "suspended"
        session.commit()
    assert _verify(
        engine, company_token.plaintext_token, now=BASE_NOW + timedelta(seconds=10)
    ).reason_code == "company_inactive"
    expect_rotate_error(
        company_token.plaintext_token, now=BASE_NOW + timedelta(seconds=10)
    )

    # --- unknown / malformed tokens -----------------------------------------
    unknown = remember(secrets.token_urlsafe(32))
    assert _verify(engine, unknown).reason_code == "unknown_token"
    expect_rotate_error(unknown, now=BASE_NOW + timedelta(seconds=10))
    malformed = remember("!" * 43)
    assert _verify(engine, malformed).reason_code == "unknown_token"
    expect_rotate_error(malformed, now=BASE_NOW + timedelta(seconds=10))

    # --- assertions ---------------------------------------------------------
    assert exceptions, "expected rejection exceptions were captured"
    assert plaintexts and digests

    rendered_exceptions = [
        f"{exc!r} {exc} {exc.args!r} {vars(exc)!r}" for exc in exceptions
    ]
    for rendered in rendered_exceptions:
        for value in plaintexts | digests:
            assert value not in rendered

    for value in plaintexts | digests:
        assert value not in repr(first)
        assert value not in repr(rotated)

    # Every audit row (serialised) for hub tokens is free of plaintext & digest.
    rows = _hub_audit_rows(engine)
    assert rows, "audit rows must exist"
    for row in rows:
        serialized = _serialize(row)
        for value in plaintexts | digests:
            assert value not in serialized

    # End-to-end scan of the whole append-only audit table as text.
    with Session(engine) as session:
        all_text = session.scalar(
            text("SELECT string_agg(audit_events::text, E'\\n') FROM audit_events")
        ) or ""
    for value in plaintexts | digests:
        assert value not in all_text

    # ORM rows never carry plaintext; only token_hash carries the digest.
    with Session(engine) as session:
        token_rows = session.scalars(select(HubToken)).all()
    assert token_rows
    for row in token_rows:
        for column in HubToken.__table__.columns:
            value = getattr(row, column.name)
            if value is None:
                continue
            rendered = str(value)
            for plaintext in plaintexts:
                assert plaintext not in rendered
            if column.name != "token_hash":
                for digest in digests:
                    assert digest not in rendered
        assert row.token_hash in digests

    # No output leaked to stdout / stderr / logging.
    captured = capsys.readouterr()
    for value in plaintexts | digests:
        assert value not in captured.out
        assert value not in captured.err
        assert value not in caplog.text


# --- rejection audit durability ----------------------------------------------


def test_rejection_audit_survives_caller_rollback(engine: Engine, org: Org) -> None:
    # verify rejection
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=issued.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=1),
        )
        session.commit()
    with Session(engine) as session:
        decision = verify_token(
            session,
            presented_token=issued.plaintext_token,
            audience="hub",
            now=BASE_NOW + timedelta(seconds=2),
        )
        assert decision.reason_code == "revoked"
        session.rollback()
    assert (
        _reject_count(
            engine,
            operation="verify",
            reason="revoked",
            token_id=issued.token_id,
            match_token_id=True,
        )
        == 1
    )

    # rotate rejection
    rotate_target = issue(
        engine, org, scopes=["expense.read"], now=BASE_NOW
    )
    with Session(engine) as session:
        with pytest.raises(HubTokenRejectedError):
            rotate_token(
                session,
                presented_token=rotate_target.plaintext_token,
                audience="hub",
                scopes=["expense.read", "invoice.read"],
                now=BASE_NOW + timedelta(seconds=10),
            )
        session.rollback()
    assert (
        _reject_count(
            engine,
            operation="rotate",
            reason="scope_not_subset",
            token_id=rotate_target.token_id,
            match_token_id=True,
        )
        == 1
    )

    # issue rejection (verified actor)
    with Session(engine) as session:
        with pytest.raises(HubTokenRejectedError):
            issue_token(
                session,
                principal=org.admin,
                employee_id=org.target_id,
                scopes=["expense.read"],
                ttl=59,
                now=BASE_NOW,
            )
        session.rollback()
    assert (
        _reject_count(
            engine,
            operation="issue",
            reason="invalid_ttl",
            actor_id=org.admin_id,
            match_actor_id=True,
        )
        == 1
    )

    # revoke rejection (verified actor)
    with Session(engine) as session:
        with pytest.raises(HubTokenRejectedError):
            revoke_token(
                session,
                principal=org.admin,
                token_id=issued.token_id,
                reason="manual",
                now=BASE_NOW + timedelta(seconds=3),
            )
        session.rollback()
    assert (
        _reject_count(
            engine,
            operation="revoke",
            reason="already_revoked",
            token_id=issued.token_id,
            match_token_id=True,
        )
        == 1
    )


# --- dedupe window ------------------------------------------------------------


def test_rejection_audit_dedupes_within_window_and_records_again_after_expiry(
    engine: Engine, org: Org
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=issued.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=1),
        )
        session.commit()

    def reject() -> None:
        decision = _verify(
            engine, issued.plaintext_token, now=BASE_NOW + timedelta(seconds=5)
        )
        assert decision.reason_code == "revoked"

    reject()
    assert (
        _reject_count(
            engine,
            operation="verify",
            reason="revoked",
            token_id=issued.token_id,
            match_token_id=True,
        )
        == 1
    )
    for _ in range(5):
        reject()
    assert (
        _reject_count(
            engine,
            operation="verify",
            reason="revoked",
            token_id=issued.token_id,
            match_token_id=True,
        )
        == 1
    )

    # A different token is a different dedupe key.
    other = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=other.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=1),
        )
        session.commit()
    decision = _verify(
        engine, other.plaintext_token, now=BASE_NOW + timedelta(seconds=5)
    )
    assert decision.reason_code == "revoked"
    assert (
        _reject_count(
            engine,
            operation="verify",
            reason="revoked",
            token_id=other.token_id,
            match_token_id=True,
        )
        == 1
    )

    # Window expiry: a fresh token whose only prior rejection row is older than
    # the dedupe window must be recorded again on the next rejection.
    expiring = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=expiring.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=1),
        )
        session.commit()
    stale = datetime.now(UTC) - timedelta(
        seconds=REJECTION_DEDUPE_WINDOW_SECONDS * 2
    )
    with Session(engine) as session:
        session.add(
            AuditEvent(
                actor_id=None,
                action=AUDIT_ACTION_REJECTED,
                resource_type=AUDIT_RESOURCE_TYPE,
                resource_id=str(expiring.token_id),
                request_id=None,
                details={
                    "operation": "verify",
                    "reason": "revoked",
                    "token_id": expiring.token_id,
                },
                created_at=stale,
            )
        )
        session.commit()
    assert (
        _reject_count(
            engine,
            operation="verify",
            reason="revoked",
            token_id=expiring.token_id,
            match_token_id=True,
        )
        == 1
    )
    first_expired_window = _verify(
        engine, expiring.plaintext_token, now=BASE_NOW + timedelta(seconds=5)
    )
    assert first_expired_window.reason_code == "revoked"
    assert (
        _reject_count(
            engine,
            operation="verify",
            reason="revoked",
            token_id=expiring.token_id,
            match_token_id=True,
        )
        == 2
    )
    # The freshly written row is inside the window, so a repeat is deduplicated.
    second_expired_window = _verify(
        engine, expiring.plaintext_token, now=BASE_NOW + timedelta(seconds=6)
    )
    assert second_expired_window.reason_code == "revoked"
    assert (
        _reject_count(
            engine,
            operation="verify",
            reason="revoked",
            token_id=expiring.token_id,
            match_token_id=True,
        )
        == 2
    )


def test_unknown_token_dedupe_key_is_not_derived_from_token_value(
    engine: Engine, org: Org
) -> None:
    first = secrets.token_urlsafe(32)
    second = secrets.token_urlsafe(32)
    before = _reject_count(
        engine,
        operation="verify",
        reason="unknown_token",
        token_id=None,
        match_token_id=True,
    )
    assert _verify(engine, first).reason_code == "unknown_token"
    after_first = _reject_count(
        engine,
        operation="verify",
        reason="unknown_token",
        token_id=None,
        match_token_id=True,
    )
    assert after_first - before <= 1
    assert _verify(engine, second).reason_code == "unknown_token"
    after_second = _reject_count(
        engine,
        operation="verify",
        reason="unknown_token",
        token_id=None,
        match_token_id=True,
    )
    assert after_second == after_first
    # The replay is also deduplicated.
    assert _verify(engine, first).reason_code == "unknown_token"
    assert (
        _reject_count(
            engine,
            operation="verify",
            reason="unknown_token",
            token_id=None,
            match_token_id=True,
        )
        == after_second
    )
    with Session(engine) as session:
        rows = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == AUDIT_ACTION_REJECTED,
                AuditEvent.resource_type == AUDIT_RESOURCE_TYPE,
                AuditEvent.details["operation"].astext == "verify",
                AuditEvent.details["reason"].astext == "unknown_token",
                AuditEvent.resource_id.is_(None),
            )
        ).all()
    for row in rows:
        serialized = _serialize(row)
        for value in (first, second, hash_token(first), hash_token(second)):
            assert value not in serialized


# --- audit failure ------------------------------------------------------------


def test_audit_write_failure_still_rejects_and_denies(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=issued.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=1),
        )
        session.commit()

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("audit backend down")

    import app.identity.hub_tokens as hub_tokens

    monkeypatch.setattr(hub_tokens, "record_event", _boom)

    # verify rejection still returns a denial decision.
    decision = _verify(
        engine, issued.plaintext_token, now=BASE_NOW + timedelta(seconds=2)
    )
    assert decision.allowed is False
    assert decision.reason_code == "revoked"

    # malformed verify still denies.
    assert _verify(
        engine, "!" * 43, now=BASE_NOW + timedelta(seconds=2)
    ).reason_code == "unknown_token"

    # rotate rejection still raises the typed code (not RuntimeError).
    with pytest.raises(HubTokenRejectedError) as rotate_exc:
        with Session(engine) as session:
            rotate_token(
                session,
                presented_token=issued.plaintext_token,
                audience="hub",
                now=BASE_NOW + timedelta(seconds=3),
            )
    assert rotate_exc.value.code == "revoked"

    # issue rejection still raises the typed code.
    with pytest.raises(HubTokenRejectedError) as issue_exc:
        with Session(engine) as session:
            issue_token(
                session,
                principal=org.admin,
                employee_id=org.target_id,
                scopes=["expense.read"],
                ttl=59,
                now=BASE_NOW,
            )
    assert issue_exc.value.code == "invalid_ttl"

    # revoke rejection still raises the typed code.
    with pytest.raises(HubTokenRejectedError) as revoke_exc:
        with Session(engine) as session:
            revoke_token(
                session,
                principal=org.admin,
                token_id=issued.token_id,
                reason="manual",
                now=BASE_NOW + timedelta(seconds=4),
            )
    assert revoke_exc.value.code == "already_revoked"

    # Token row unchanged and no new tokens created by any rejection.
    assert _token_count(engine) == 1
    with Session(engine) as session:
        row = session.get(HubToken, issued.token_id)
        assert row is not None
        assert row.revoked_at == BASE_NOW + timedelta(seconds=1)
        assert row.revocation_reason == "manual"


def test_rejection_dedupe_query_failure_still_rejects(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=issued.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=1),
        )
        session.commit()

    import app.identity.hub_tokens as hub_tokens

    def _boom(*_args: object, **_kwargs: object) -> bool:
        raise RuntimeError("dedupe query down")

    monkeypatch.setattr(hub_tokens, "_recent_rejection_exists", _boom)

    decision = _verify(
        engine, issued.plaintext_token, now=BASE_NOW + timedelta(seconds=2)
    )
    assert decision.allowed is False
    assert decision.reason_code == "revoked"
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            rotate_token(
                session,
                presented_token=issued.plaintext_token,
                audience="hub",
                now=BASE_NOW + timedelta(seconds=3),
            )
    assert excinfo.value.code == "revoked"


# --- atomicity of successful writes with their audit rows ---------------------


def test_successful_issue_writes_token_and_audit_in_same_transaction(
    engine: Engine, org: Org
) -> None:
    with Session(engine) as session:
        result = issue_token(
            session,
            principal=org.admin,
            employee_id=org.target_id,
            scopes=["expense.read"],
            ttl=3600,
            now=BASE_NOW,
        )
        assert result.token_id is not None
        # Uncommitted: invisible to another connection.
        with Session(engine) as observer:
            assert observer.scalar(select(func.count()).select_from(HubToken)) == 0
            assert (
                observer.scalar(
                    select(func.count())
                    .select_from(AuditEvent)
                    .where(
                        AuditEvent.action == AUDIT_ACTION_ISSUED,
                        AuditEvent.resource_id == str(result.token_id),
                    )
                )
                == 0
            )
        session.rollback()

    assert _token_count(engine) == 0
    with Session(engine) as session:
        issued_after_rollback = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == AUDIT_ACTION_ISSUED,
                AuditEvent.resource_id == str(result.token_id),
            )
        ).all()
    assert issued_after_rollback == []

    committed = issue(engine, org, now=BASE_NOW)
    assert _token_count(engine) == 1
    with Session(engine) as session:
        audits = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == AUDIT_ACTION_ISSUED,
                AuditEvent.resource_id == str(committed.token_id),
            )
        ).all()
    assert len(audits) == 1


def test_rotate_rollback_leaves_old_token_intact_and_no_new_token(
    engine: Engine, org: Org
) -> None:
    old = issue(engine, org, ttl=3600, now=BASE_NOW)
    with Session(engine) as session:
        rotated = rotate_token(
            session,
            presented_token=old.plaintext_token,
            audience="hub",
            now=BASE_NOW + timedelta(seconds=60),
        )
        # Not committed: everything rolls back together.
        session.rollback()
        rolled_back_new_id = rotated.token_id

    assert _token_count(engine) == 1
    with Session(engine) as session:
        row = session.get(HubToken, old.token_id)
        assert row is not None
        assert row.revoked_at is None
        assert row.revocation_reason is None
        assert (
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action.in_(
                        [AUDIT_ACTION_ROTATED, AUDIT_ACTION_REVOKED]
                    ),
                    AuditEvent.resource_id.in_(
                        [str(old.token_id), str(rolled_back_new_id)]
                    ),
                )
            ).all()
            == []
        )
    assert _verify(
        engine, old.plaintext_token, now=BASE_NOW + timedelta(seconds=70)
    ).allowed is True
