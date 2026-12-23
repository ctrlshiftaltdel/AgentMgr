"""Lifecycle service tests for Hub Opaque Tokens (issue / verify / rotate / revoke).

All timestamps are injected (no sleeping) and every test builds its own
organisation.  Denials are checked for stable reason codes, unchanged token
rows and rejection audit rows.
"""

from __future__ import annotations

import secrets
from datetime import timedelta
from typing import Any

import pytest
from alembic import command
from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from sqlalchemy.sql.dml import Update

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
    MAX_TTL_SECONDS,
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
    assert_rejection_code,
    assert_verify_decision,
    engine,
    issue,
    org,
)

pytest_plugins: tuple[str, ...] = ()


@pytest.fixture(scope="module", autouse=True)
def _schema(test_db_url: str) -> None:
    command.upgrade(alembic_config(), "head")


def _token_row(engine: Engine, token_id: int) -> HubToken | None:
    with Session(engine) as session:
        return session.get(HubToken, token_id)


def _token_count(engine: Engine) -> int:
    with Session(engine) as session:
        return int(session.scalar(select(func.count()).select_from(HubToken)) or 0)


def _snapshot(engine: Engine, token_id: int) -> dict[str, Any] | None:
    with Session(engine) as session:
        row = session.get(HubToken, token_id)
        if row is None:
            return None
        return {
            "token_hash": row.token_hash,
            "company_id": row.company_id,
            "employee_id": row.employee_id,
            "audience": row.audience,
            "scopes": list(row.scopes),
            "expires_at": row.expires_at,
            "rotated_from_token_id": row.rotated_from_token_id,
            "revoked_at": row.revoked_at,
            "revocation_reason": row.revocation_reason,
            "revoked_by_employee_id": row.revoked_by_employee_id,
        }


def _hub_audits(engine: Engine) -> list[AuditEvent]:
    with Session(engine) as session:
        return list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.resource_type == AUDIT_RESOURCE_TYPE)
                .order_by(AuditEvent.id)
            )
        )


def _rejection_audits(
    engine: Engine,
    *,
    reason: str,
    operation: str,
    token_id: int | None = None,
    match_token_id: bool = False,
) -> list[AuditEvent]:
    with Session(engine) as session:
        stmt = select(AuditEvent).where(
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
        return list(session.scalars(stmt.order_by(AuditEvent.id)))


def _issue_reject(engine: Engine, org: Org, **kwargs: Any) -> HubTokenRejectedError:
    with pytest.raises(HubTokenRejectedError) as excinfo:
        issue(engine, org, **kwargs)
    assert_rejection_code(excinfo.value)
    return excinfo.value


# --- issuance (positive) ------------------------------------------------------


def test_issue_token_returns_plaintext_once_and_stores_only_digest(
    engine: Engine, org: Org
) -> None:
    result = issue(
        engine,
        org,
        scopes=["invoice.read", "expense.read", "invoice.read"],
        ttl=7200,
        now=BASE_NOW,
        request_id="req-issue-1",
    )
    plaintext = result.plaintext_token
    digest = hash_token(plaintext)
    assert len(plaintext) == 43
    assert result.company_id == org.company_id
    assert result.employee_id == org.target_id
    assert result.audience == "hub"
    assert result.scopes == ("expense.read", "invoice.read")
    assert result.issued_by_employee_id == org.admin_id
    assert result.issued_at == BASE_NOW
    assert result.expires_at == BASE_NOW + timedelta(seconds=7200)
    assert result.rotated_from_token_id is None
    assert plaintext not in repr(result)

    row = _token_row(engine, result.token_id)
    assert row is not None
    assert row.token_hash == digest
    assert row.company_id == org.company_id
    assert row.employee_id == org.target_id
    assert row.audience == "hub"
    assert list(row.scopes) == ["expense.read", "invoice.read"]
    assert row.issued_by_employee_id == org.admin_id
    assert row.issued_at == BASE_NOW
    assert row.expires_at == BASE_NOW + timedelta(seconds=7200)
    assert row.rotated_from_token_id is None
    assert row.revoked_at is None
    assert row.revocation_reason is None
    assert row.revoked_by_employee_id is None
    # The ORM object carries only the digest, never the plaintext.
    for column in HubToken.__table__.columns:
        value = getattr(row, column.name)
        assert value is None or plaintext not in str(value)

    audits = [
        row
        for row in _hub_audits(engine)
        if row.resource_id == str(result.token_id)
    ]
    assert len(audits) == 1
    event = audits[0]
    assert event.action == AUDIT_ACTION_ISSUED
    assert event.resource_type == AUDIT_RESOURCE_TYPE
    assert event.resource_id == str(result.token_id)
    assert event.actor_id == org.admin_id
    assert event.request_id == "req-issue-1"
    assert event.details["token_id"] == result.token_id
    assert event.details["company_id"] == org.company_id
    assert event.details["employee_id"] == org.target_id
    assert event.details["issued_by_employee_id"] == org.admin_id
    assert event.details["audience"] == "hub"
    assert event.details["scopes"] == ["expense.read", "invoice.read"]
    assert event.details["rotated_from_token_id"] is None
    assert event.details["expires_at"] == result.expires_at.isoformat()
    serialized = (
        f"{event.action} {event.resource_type} {event.resource_id} "
        f"{event.request_id} {event.details}"
    )
    assert plaintext not in serialized
    assert digest not in serialized


# --- issuance (negative) ------------------------------------------------------


def _assert_issue_denied(
    engine: Engine,
    org: Org,
    err: HubTokenRejectedError,
    *,
    code: str,
    actor_id: int | None,
) -> None:
    assert err.code == code
    assert code in str(err)
    assert _token_count(engine) == 0
    all_rows = _rejection_audits(engine, reason=code, operation="issue")
    rows = [row for row in all_rows if row.actor_id == actor_id]
    # Each test has its own fresh actor id, so exactly one audit for this actor.
    assert len(rows) == 1
    assert rows[0].resource_id is None
    assert rows[0].details["operation"] == "issue"
    assert rows[0].details["reason"] == code


def test_issue_rejects_issuer_without_permission(engine: Engine, org: Org) -> None:
    err = _issue_reject(engine, org, principal=org.no_perm)
    _assert_issue_denied(
        engine, org, err, code="permission_denied", actor_id=org.no_perm_id
    )


def test_issue_rejects_inactive_issuer(engine: Engine, org: Org) -> None:
    principal = Principal(employee_id=org.inactive_admin_id, company_id=org.company_id)
    err = _issue_reject(engine, org, principal=principal)
    _assert_issue_denied(
        engine, org, err, code="issuer_inactive", actor_id=org.inactive_admin_id
    )


def test_issue_rejects_principal_company_mismatch(engine: Engine, org: Org) -> None:
    principal = Principal(
        employee_id=org.admin_id, company_id=org.other_company_id
    )
    err = _issue_reject(engine, org, principal=principal)
    _assert_issue_denied(
        engine, org, err, code="principal_mismatch", actor_id=org.admin_id
    )


def test_issue_rejects_inactive_company(engine: Engine, org: Org) -> None:
    err = _issue_reject(engine, org, principal=org.suspended_admin)
    _assert_issue_denied(
        engine,
        org,
        err,
        code="company_inactive",
        actor_id=org.suspended_admin_id,
    )


def test_issue_rejects_missing_target(engine: Engine, org: Org) -> None:
    err = _issue_reject(engine, org, employee_id=2_000_000_111)
    _assert_issue_denied(
        engine, org, err, code="target_not_found", actor_id=org.admin_id
    )


def test_issue_rejects_inactive_target(engine: Engine, org: Org) -> None:
    err = _issue_reject(engine, org, employee_id=org.target_inactive_id)
    _assert_issue_denied(
        engine, org, err, code="target_inactive", actor_id=org.admin_id
    )


def test_issue_rejects_cross_company_target(engine: Engine, org: Org) -> None:
    err = _issue_reject(engine, org, employee_id=org.foreign_target_id)
    _assert_issue_denied(
        engine, org, err, code="cross_company_target", actor_id=org.admin_id
    )


@pytest.mark.parametrize("ttl", [0, 59, MAX_TTL_SECONDS + 1, "60", True])
def test_issue_rejects_ttl_out_of_range(engine: Engine, org: Org, ttl: Any) -> None:
    err = _issue_reject(engine, org, ttl=ttl)
    _assert_issue_denied(engine, org, err, code="invalid_ttl", actor_id=org.admin_id)
    # Message only carries the stable code, never the rejected value.
    assert str(err) == "hub token operation rejected: invalid_ttl"


@pytest.mark.parametrize(
    "scopes",
    [
        [],
        ["Bad.Scope"],
        ["expense read"],
        ["expense\nread"],
        ["报销"],
        [""],
        ["a" * 65],
        [f"scope_{index}" for index in range(33)],
    ],
)
def test_issue_rejects_invalid_scopes(
    engine: Engine, org: Org, scopes: Any
) -> None:
    err = _issue_reject(engine, org, scopes=scopes)
    _assert_issue_denied(
        engine, org, err, code="invalid_scopes", actor_id=org.admin_id
    )
    # Offending caller input is never echoed back.
    context = repr(err.context)
    for value in scopes:
        if isinstance(value, str) and len(value) >= 4:
            assert value not in context
            assert value not in str(err)


# --- verification -------------------------------------------------------------


def test_verify_token_allowed_returns_fields_and_writes_used_audit(
    engine: Engine, org: Org
) -> None:
    issued = issue(
        engine,
        org,
        scopes=["expense.read", "invoice.read"],
        ttl=3600,
        now=BASE_NOW,
    )
    with Session(engine) as session:
        decision = verify_token(
            session,
            presented_token=issued.plaintext_token,
            audience="hub",
            used_audit="caller",
            now=BASE_NOW + timedelta(seconds=10),
            request_id="req-verify-1",
        )
        assert_verify_decision(decision)
        assert decision.allowed is True
        assert decision.reason_code is None
        assert decision.token_id == issued.token_id
        assert decision.company_id == org.company_id
        assert decision.employee_id == org.target_id
        assert decision.scopes == ("expense.read", "invoice.read")
        assert decision.expires_at == BASE_NOW + timedelta(seconds=3600)
        session.commit()

    audits = [
        row
        for row in _hub_audits(engine)
        if row.action == AUDIT_ACTION_USED
        and row.resource_id == str(issued.token_id)
    ]
    assert len(audits) == 1
    event = audits[0]
    assert event.actor_id == org.target_id
    assert event.resource_id == str(issued.token_id)
    assert event.request_id == "req-verify-1"
    assert event.details["token_id"] == issued.token_id
    assert event.details["company_id"] == org.company_id
    assert event.details["employee_id"] == org.target_id
    assert event.details["scopes"] == ["expense.read", "invoice.read"]
    serialized = f"{event.action} {event.details}"
    assert issued.plaintext_token not in serialized
    assert hash_token(issued.plaintext_token) not in serialized


def test_verify_requires_used_audit_mode(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        with pytest.raises(TypeError):
            verify_token(
                session,
                presented_token=issued.plaintext_token,
                audience="hub",
            )
        with pytest.raises(ValueError):
            verify_token(
                session,
                presented_token=issued.plaintext_token,
                audience="hub",
                used_audit="bogus",  # type: ignore[arg-type]
            )


def _verify(
    engine: Engine,
    presented: str,
    *,
    audience: str = "hub",
    now: Any = None,
    used_audit: str = "caller",
    request_id: str | None = None,
):
    with Session(engine) as session:
        decision = verify_token(
            session,
            presented_token=presented,
            audience=audience,
            used_audit=used_audit,  # type: ignore[arg-type]
            now=now or BASE_NOW + timedelta(seconds=10),
            request_id=request_id,
        )
        assert_verify_decision(decision)
        session.commit()
        return decision


def test_verify_unknown_valid_shape_token_denied(engine: Engine, org: Org) -> None:
    presented = secrets.token_urlsafe(32)
    decision = _verify(engine, presented)
    assert decision.allowed is False
    assert decision.reason_code == "unknown_token"
    assert decision.token_id is None
    rows = _rejection_audits(
        engine, reason="unknown_token", operation="verify", match_token_id=True
    )
    assert len(rows) >= 1
    assert rows[0].actor_id is None
    assert rows[0].resource_id is None
    serialized = f"{rows[0].details} {rows[0].resource_id}"
    assert presented not in serialized
    assert hash_token(presented) not in serialized


def test_verify_malformed_token_denied_without_hashing(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.identity.hub_tokens as hub_tokens

    calls: list[str] = []

    def _boom(plaintext: str) -> str:
        calls.append(plaintext)
        raise AssertionError("hash_token must not be called for malformed input")

    monkeypatch.setattr(hub_tokens, "hash_token", _boom)
    decision = _verify(engine, "!" * 43)
    assert decision.allowed is False
    assert decision.reason_code == "unknown_token"
    assert calls == []
    rows = _rejection_audits(
        engine, reason="unknown_token", operation="verify", match_token_id=True
    )
    assert len(rows) >= 1
    assert all("!" * 43 not in str(row.details) for row in rows)


def test_verify_audience_mismatch_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    decision = _verify(engine, issued.plaintext_token, audience="other")
    assert decision.allowed is False
    assert decision.reason_code == "audience_mismatch"
    assert decision.token_id == issued.token_id
    rows = _rejection_audits(
        engine,
        reason="audience_mismatch",
        operation="verify",
        token_id=issued.token_id,
        match_token_id=True,
    )
    assert len(rows) == 1
    assert rows[0].actor_id is None
    assert "other" not in str(rows[0].details)


def test_verify_expired_and_boundary_eq_expires_at(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, ttl=3600, now=BASE_NOW)
    expires_at = BASE_NOW + timedelta(seconds=3600)

    allowed = _verify(engine, issued.plaintext_token, now=expires_at - timedelta(seconds=1))
    assert allowed.allowed is True

    boundary = _verify(engine, issued.plaintext_token, now=expires_at)
    assert boundary.allowed is False
    assert boundary.reason_code == "expired"
    assert boundary.token_id == issued.token_id

    after = _verify(engine, issued.plaintext_token, now=expires_at + timedelta(seconds=1))
    assert after.allowed is False
    assert after.reason_code == "expired"

    rows = _rejection_audits(
        engine,
        reason="expired",
        operation="verify",
        token_id=issued.token_id,
        match_token_id=True,
    )
    # First refusal at the boundary writes one audit; the second is deduplicated.
    assert len(rows) == 1
    assert rows[0].actor_id is None


def test_verify_revoked_denied(engine: Engine, org: Org) -> None:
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
    decision = _verify(engine, issued.plaintext_token)
    assert decision.allowed is False
    assert decision.reason_code == "revoked"
    assert decision.token_id == issued.token_id
    rows = _rejection_audits(
        engine,
        reason="revoked",
        operation="verify",
        token_id=issued.token_id,
        match_token_id=True,
    )
    assert len(rows) == 1
    assert rows[0].actor_id is None


def test_verify_employee_inactive_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        employee = session.get(Employee, org.target_id)
        assert employee is not None
        employee.status = "left"
        session.commit()
    decision = _verify(engine, issued.plaintext_token)
    assert decision.allowed is False
    assert decision.reason_code == "employee_inactive"
    rows = _rejection_audits(
        engine,
        reason="employee_inactive",
        operation="verify",
        token_id=issued.token_id,
        match_token_id=True,
    )
    assert len(rows) == 1
    assert rows[0].actor_id is None


def test_verify_company_inactive_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        company = session.get(Company, org.company_id)
        assert company is not None
        company.status = "closed"
        session.commit()
    decision = _verify(engine, issued.plaintext_token)
    assert decision.allowed is False
    assert decision.reason_code == "company_inactive"
    rows = _rejection_audits(
        engine,
        reason="company_inactive",
        operation="verify",
        token_id=issued.token_id,
        match_token_id=True,
    )
    assert len(rows) == 1
    assert rows[0].actor_id is None


# --- rotation (positive) ------------------------------------------------------


def test_rotate_token_inherits_scopes_and_expiry_and_revokes_old(
    engine: Engine, org: Org
) -> None:
    old = issue(
        engine,
        org,
        scopes=["invoice.read", "expense.read"],
        ttl=7200,
        now=BASE_NOW,
    )
    rotated_at = BASE_NOW + timedelta(seconds=60)
    with Session(engine) as session:
        new = rotate_token(
            session,
            presented_token=old.plaintext_token,
            audience="hub",
            now=rotated_at,
            request_id="req-rotate-1",
        )
        session.commit()

    assert new.token_id != old.token_id
    assert new.plaintext_token != old.plaintext_token
    assert new.rotated_from_token_id == old.token_id
    assert new.scopes == old.scopes
    assert new.expires_at == old.expires_at
    assert new.issued_at == rotated_at
    # Rotation inherits the original issuer (the authorisation source) from the
    # rotated row; the holder stays the actor / revoker of the old row.
    assert old.issued_by_employee_id == org.admin_id
    assert new.issued_by_employee_id == org.admin_id
    assert new.company_id == org.company_id
    assert new.employee_id == org.target_id

    old_row = _token_row(engine, old.token_id)
    assert old_row is not None
    assert old_row.revoked_at == rotated_at
    assert old_row.revocation_reason == "rotated"
    assert old_row.revoked_by_employee_id == org.target_id
    assert old_row.token_hash == hash_token(old.plaintext_token)

    new_row = _token_row(engine, new.token_id)
    assert new_row is not None
    assert new_row.token_hash == hash_token(new.plaintext_token)
    assert new_row.rotated_from_token_id == old.token_id
    assert new_row.issued_by_employee_id == org.admin_id
    assert new_row.revoked_at is None
    assert list(new_row.scopes) == ["expense.read", "invoice.read"]

    audits = [
        row
        for row in _hub_audits(engine)
        if row.resource_id in {str(old.token_id), str(new.token_id)}
    ]
    rotated = [row for row in audits if row.action == AUDIT_ACTION_ROTATED]
    revoked = [row for row in audits if row.action == AUDIT_ACTION_REVOKED]
    assert len(rotated) == 1
    assert len(revoked) == 1
    assert rotated[0].resource_id == str(new.token_id)
    assert rotated[0].actor_id == org.target_id
    assert rotated[0].request_id == "req-rotate-1"
    assert rotated[0].details["rotated_from_token_id"] == old.token_id
    assert rotated[0].details["token_id"] == new.token_id
    assert rotated[0].details["issued_by_employee_id"] == org.admin_id
    assert rotated[0].details["employee_id"] == org.target_id
    assert revoked[0].resource_id == str(old.token_id)
    assert revoked[0].actor_id == org.target_id
    assert revoked[0].details["revocation_reason"] == "rotated"
    assert revoked[0].details["revoked_by_employee_id"] == org.target_id
    serialized = " ".join(
        f"{row.action} {row.details}" for row in audits
    )
    for secret_value in (
        old.plaintext_token,
        new.plaintext_token,
        hash_token(old.plaintext_token),
        hash_token(new.plaintext_token),
    ):
        assert secret_value not in serialized

    # Old plaintext stops working immediately; the new one works.
    old_verify = _verify(
        engine, old.plaintext_token, now=rotated_at + timedelta(seconds=1)
    )
    assert old_verify.allowed is False
    assert old_verify.reason_code == "revoked"
    new_verify = _verify(
        engine, new.plaintext_token, now=rotated_at + timedelta(seconds=1)
    )
    assert new_verify.allowed is True
    assert new_verify.token_id == new.token_id


def test_rotate_token_narrows_scopes_and_ttl(engine: Engine, org: Org) -> None:
    old = issue(
        engine,
        org,
        scopes=["expense.read", "invoice.read"],
        ttl=7200,
        now=BASE_NOW,
    )
    rotated_at = BASE_NOW + timedelta(seconds=60)
    with Session(engine) as session:
        new = rotate_token(
            session,
            presented_token=old.plaintext_token,
            audience="hub",
            scopes=["expense.read"],
            ttl=600,
            now=rotated_at,
        )
        session.commit()
    assert new.scopes == ("expense.read",)
    assert new.expires_at == rotated_at + timedelta(seconds=600)
    assert new.expires_at <= old.expires_at
    assert new.rotated_from_token_id == old.token_id


def test_rotate_token_allows_ttl_exactly_remaining(engine: Engine, org: Org) -> None:
    old = issue(engine, org, ttl=3600, now=BASE_NOW)
    rotated_at = BASE_NOW + timedelta(seconds=600)
    with Session(engine) as session:
        new = rotate_token(
            session,
            presented_token=old.plaintext_token,
            audience="hub",
            ttl=3000,
            now=rotated_at,
        )
        session.commit()
    assert new.expires_at == old.expires_at


def test_rotate_audience_mismatch_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        audience="other",
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert err.code == "audience_mismatch"
    assert _token_count(engine) == 1


def test_rotate_employee_inactive_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    with Session(engine) as session:
        employee = session.get(Employee, org.target_id)
        assert employee is not None
        employee.status = "inactive"
        session.commit()
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert err.code == "employee_inactive"
    assert _token_count(engine) == 1


def test_rotate_company_inactive_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    with Session(engine) as session:
        company = session.get(Company, org.company_id)
        assert company is not None
        company.status = "suspended"
        session.commit()
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert err.code == "company_inactive"
    assert _token_count(engine) == 1


# --- rotation (negative) ------------------------------------------------------


def _assert_rotate_denied(
    engine: Engine,
    org: Org,
    *,
    token_id: int,
    before: dict[str, Any] | None,
    presented: str,
    **kwargs: Any,
) -> HubTokenRejectedError:
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            rotate_token(
                session,
                presented_token=presented,
                audience=kwargs.pop("audience", "hub"),
                **kwargs,
            )
    err = excinfo.value
    assert_rejection_code(err)
    assert err.code in str(err)
    assert "hub token operation rejected:" in str(err)
    after = _snapshot(engine, token_id) if before is not None else None
    if before is not None:
        assert after == before
    rendered = f"{err!r} {err} {err.args!r} {vars(err)!r}"
    assert presented not in rendered
    assert hash_token(presented) not in rendered
    if before is not None:
        rows = _rejection_audits(
            engine,
            reason=err.code,
            operation="rotate",
            token_id=token_id,
            match_token_id=True,
        )
        assert len(rows) == 1
        assert rows[0].actor_id is None
        assert rows[0].details["company_id"] == org.company_id
        assert rows[0].details["employee_id"] == org.target_id
    return err


def test_rotate_unknown_token_denied(engine: Engine, org: Org) -> None:
    presented = secrets.token_urlsafe(32)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=0,
        before=None,
        presented=presented,
        now=BASE_NOW,
    )
    assert_rejection_code(err)
    assert err.code == "unknown_token"
    assert _token_count(engine) == 0
    rows = _rejection_audits(
        engine, reason="unknown_token", operation="rotate", match_token_id=True
    )
    assert len(rows) >= 1
    assert rows[0].actor_id is None
    assert rows[0].resource_id is None
    assert presented not in str(rows[0].details)


def test_rotate_malformed_token_denied_without_hashing(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.identity.hub_tokens as hub_tokens

    def _boom(plaintext: str) -> str:
        raise AssertionError("hash_token must not be called for malformed input")

    monkeypatch.setattr(hub_tokens, "hash_token", _boom)
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            rotate_token(
                session,
                presented_token="?" * 43,
                audience="hub",
                now=BASE_NOW,
            )
    assert_rejection_code(excinfo.value)
    assert excinfo.value.code == "unknown_token"


def test_rotate_revoked_token_denied(engine: Engine, org: Org) -> None:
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
    before = _snapshot(engine, issued.token_id)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        now=BASE_NOW + timedelta(seconds=2),
    )
    assert err.code == "revoked"
    assert _token_count(engine) == 1
    rows = _rejection_audits(
        engine,
        reason="revoked",
        operation="rotate",
        token_id=issued.token_id,
        match_token_id=True,
    )
    assert len(rows) == 1
    assert rows[0].actor_id is None
    assert rows[0].details["employee_id"] == org.target_id
    assert rows[0].details["company_id"] == org.company_id


def test_rotate_expired_token_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, ttl=60, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        now=BASE_NOW + timedelta(seconds=60),
    )
    assert err.code == "expired"
    assert _token_count(engine) == 1


def test_rotate_scope_expansion_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, scopes=["expense.read"], now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        scopes=["expense.read", "invoice.read"],
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert err.code == "scope_not_subset"
    assert _token_count(engine) == 1


def test_rotate_empty_scopes_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, scopes=["expense.read"], now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        scopes=[],
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert err.code == "invalid_scopes"
    assert _token_count(engine) == 1


@pytest.mark.parametrize(
    "scopes",
    [
        ["Bad.Scope"],
        ["expense read"],
        ["报销"],
        ["a" * 65],
        [f"scope_{index}" for index in range(33)],
    ],
)
def test_rotate_non_empty_malformed_scopes_denied(
    engine: Engine, org: Org, scopes: Any
) -> None:
    issued = issue(engine, org, scopes=["expense.read"], now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        scopes=scopes,
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert err.code == "invalid_scopes"
    assert _token_count(engine) == 1
    context = repr(err.context)
    for value in scopes:
        if isinstance(value, str) and len(value) >= 4:
            assert value not in context
            assert value not in str(err)


def test_rotate_invalid_ttl_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, ttl=3600, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        ttl=59,
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert err.code == "invalid_ttl"
    assert _token_count(engine) == 1


def test_rotate_attempt_to_extend_expiry_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, ttl=3600, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    err = _assert_rotate_denied(
        engine,
        org,
        token_id=issued.token_id,
        before=before,
        presented=issued.plaintext_token,
        ttl=3600,
        now=BASE_NOW + timedelta(seconds=10),
    )
    assert err.code == "expiry_extension_denied"
    assert _token_count(engine) == 1


# --- revocation ---------------------------------------------------------------


def test_revoke_by_authorized_admin_same_company(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        row = revoke_token(
            session,
            principal=org.admin,
            token_id=issued.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=30),
            request_id="req-revoke-1",
        )
        assert row.revoked_at == BASE_NOW + timedelta(seconds=30)
        assert row.revocation_reason == "manual"
        assert row.revoked_by_employee_id == org.admin_id
        session.commit()

    stored = _token_row(engine, issued.token_id)
    assert stored is not None
    assert stored.revoked_at == BASE_NOW + timedelta(seconds=30)
    assert stored.revocation_reason == "manual"
    assert stored.revoked_by_employee_id == org.admin_id

    audits = [
        event
        for event in _hub_audits(engine)
        if event.action == AUDIT_ACTION_REVOKED
        and event.resource_id == str(issued.token_id)
        and event.details.get("revocation_reason") == "manual"
    ]
    assert len(audits) == 1
    assert audits[0].actor_id == org.admin_id
    assert audits[0].resource_id == str(issued.token_id)
    assert audits[0].request_id == "req-revoke-1"
    assert audits[0].details["revoked_by_employee_id"] == org.admin_id

    decision = _verify(engine, issued.plaintext_token)
    assert decision.allowed is False
    assert decision.reason_code == "revoked"


def test_revoke_by_token_owner_without_permission(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.target,
            token_id=issued.token_id,
            reason="lost_device",
            now=BASE_NOW + timedelta(seconds=30),
        )
        session.commit()
    stored = _token_row(engine, issued.token_id)
    assert stored is not None
    assert stored.revoked_at is not None
    assert stored.revocation_reason == "lost_device"
    assert stored.revoked_by_employee_id == org.target_id
    audit_rows = [
        event
        for event in _hub_audits(engine)
        if event.action == AUDIT_ACTION_REVOKED
        and event.resource_id == str(issued.token_id)
        and event.details.get("revocation_reason") == "lost_device"
    ]
    assert len(audit_rows) == 1
    assert audit_rows[0].actor_id == org.target_id


@pytest.mark.parametrize(
    ("principal_name", "expected_code"),
    [
        ("other_admin", "unknown_token"),
        ("no_perm", "permission_denied"),
        ("inactive_admin", "revoker_inactive"),
        ("principal_mismatch", "principal_mismatch"),
    ],
)
def test_revoke_unauthorized_subject_denied(
    engine: Engine,
    org: Org,
    principal_name: str,
    expected_code: str,
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    if principal_name == "inactive_admin":
        principal = Principal(
            employee_id=org.inactive_admin_id, company_id=org.company_id
        )
    elif principal_name == "principal_mismatch":
        principal = Principal(
            employee_id=org.admin_id, company_id=org.other_company_id
        )
    else:
        principal = getattr(org, principal_name)
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            revoke_token(
                session,
                principal=principal,
                token_id=issued.token_id,
                reason="manual",
                now=BASE_NOW + timedelta(seconds=30),
            )
    err = excinfo.value
    assert_rejection_code(err)
    assert err.code == expected_code
    assert _snapshot(engine, issued.token_id) == before
    # Before the row is located and authorisation is confirmed, the requested
    # caller-supplied id is never written as the audit resource_id.
    rows = [
        row
        for row in _rejection_audits(
            engine,
            reason=expected_code,
            operation="revoke",
            token_id=None,
            match_token_id=True,
        )
        if row.actor_id == principal.employee_id
    ]
    assert len(rows) == 1
    assert rows[0].resource_id is None
    assert rows[0].details["requested_token_id"] == issued.token_id


def test_revoke_already_revoked_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    first_at = BASE_NOW + timedelta(seconds=30)
    with Session(engine) as session:
        revoke_token(
            session,
            principal=org.admin,
            token_id=issued.token_id,
            reason="manual",
            now=first_at,
        )
        session.commit()
    before = _snapshot(engine, issued.token_id)
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            revoke_token(
                session,
                principal=org.admin,
                token_id=issued.token_id,
                reason="other_reason",
                now=first_at + timedelta(seconds=5),
            )
    assert_rejection_code(excinfo.value)
    assert excinfo.value.code == "already_revoked"
    assert _snapshot(engine, issued.token_id) == before
    rows = _rejection_audits(
        engine,
        reason="already_revoked",
        operation="revoke",
        token_id=issued.token_id,
        match_token_id=True,
    )
    assert len(rows) == 1
    assert rows[0].actor_id == org.admin_id


def test_revoke_expired_token_denied(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, ttl=60, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            revoke_token(
                session,
                principal=org.admin,
                token_id=issued.token_id,
                reason="manual",
                now=BASE_NOW + timedelta(seconds=60),
            )
    assert_rejection_code(excinfo.value)
    assert excinfo.value.code == "expired"
    assert _snapshot(engine, issued.token_id) == before
    rows = _rejection_audits(
        engine,
        reason="expired",
        operation="revoke",
        token_id=issued.token_id,
        match_token_id=True,
    )
    assert len(rows) == 1
    assert rows[0].actor_id == org.admin_id


@pytest.mark.parametrize("reason", ["rotated", "Bad Reason", "", "R", "a" * 65])
def test_revoke_invalid_reason_denied(
    engine: Engine, org: Org, reason: str
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            revoke_token(
                session,
                principal=org.admin,
                token_id=issued.token_id,
                reason=reason,
                now=BASE_NOW + timedelta(seconds=30),
            )
    assert_rejection_code(excinfo.value)
    assert excinfo.value.code == "invalid_revocation_reason"
    assert _snapshot(engine, issued.token_id) == before
    rows = [
        row
        for row in _rejection_audits(
            engine,
            reason="invalid_revocation_reason",
            operation="revoke",
            token_id=None,
            match_token_id=True,
        )
        if row.actor_id == org.admin_id
    ]
    assert len(rows) == 1
    assert rows[0].resource_id is None
    assert rows[0].details["requested_token_id"] == issued.token_id
    if reason:
        assert reason not in str(rows[0].details)


def test_revoke_unknown_token_denied(engine: Engine, org: Org) -> None:
    with pytest.raises(HubTokenRejectedError) as excinfo:
        with Session(engine) as session:
            revoke_token(
                session,
                principal=org.admin,
                token_id=2_000_000_222,
                reason="manual",
                now=BASE_NOW,
            )
    assert_rejection_code(excinfo.value)
    assert excinfo.value.code == "unknown_token"
    rows = [
        row
        for row in _rejection_audits(
            engine,
            reason="unknown_token",
            operation="revoke",
            token_id=None,
            match_token_id=True,
        )
        if row.actor_id == org.admin_id
    ]
    assert len(rows) == 1
    assert rows[0].resource_id is None
    assert rows[0].details["requested_token_id"] == 2_000_000_222


class _ZeroRowcountResult:
    rowcount = 0


class _ZeroRowcountSession(Session):
    """Force the conditional ``UPDATE hub_tokens`` to report ``rowcount == 0``.

    Used to exercise the defensive ``concurrent_update`` branch (unreachable in
    normal PostgreSQL row-lock semantics because the row is locked with
    ``SELECT ... FOR UPDATE`` right before the conditional update).
    """

    def execute(self, statement, *args, **kwargs):  # type: ignore[override]
        table = getattr(statement, "table", None)
        if (
            isinstance(statement, Update)
            and getattr(table, "name", None) == HubToken.__tablename__
        ):
            return _ZeroRowcountResult()
        return super().execute(statement, *args, **kwargs)


def _revoke_denied(
    engine: Engine,
    principal: Principal,
    target_id: int,
    *,
    expected_code: str,
    row_exists: bool,
) -> HubTokenRejectedError:
    with Session(engine) as session:
        with pytest.raises(HubTokenRejectedError) as excinfo:
            revoke_token(
                session,
                principal=principal,
                token_id=target_id,
                reason="manual",
                now=BASE_NOW + timedelta(seconds=30),
            )
        err = excinfo.value
        assert_rejection_code(err)
        assert err.code == expected_code
        # The rejected caller transaction is still open here: if the service had
        # locked any row for this unauthorised caller, NOWAIT would fail.
        if row_exists:
            with engine.connect() as connection:
                with connection.begin():
                    connection.execute(
                        text(
                            "SELECT token_id FROM hub_tokens "
                            "WHERE token_id = :id FOR UPDATE NOWAIT"
                        ),
                        {"id": target_id},
                    )
    return err


def _single_revoke_reject_audit(
    engine: Engine,
    *,
    principal: Principal,
    reason: str,
    requested_token_id: int,
) -> Any:
    rows = [
        row
        for row in _rejection_audits(
            engine,
            reason=reason,
            operation="revoke",
            token_id=None,
            match_token_id=True,
        )
        if row.actor_id == principal.employee_id
        and row.details.get("requested_token_id") == requested_token_id
    ]
    assert len(rows) == 1
    assert rows[0].resource_id is None
    return rows[0]


def test_revoke_other_org_admin_cannot_enumerate_tokens(
    engine: Engine, org: Org
) -> None:
    # Tokens in org A (foreign to org B admin) and in org B (same org, other owner).
    foreign_token = issue(engine, org, now=BASE_NOW)
    foreign_owned = issue(
        engine,
        org,
        principal=org.other_admin,
        employee_id=org.foreign_target_id,
        now=BASE_NOW,
    )
    before = _snapshot(engine, foreign_token.token_id)
    errors = [
        _revoke_denied(
            engine,
            org.other_admin,
            foreign_token.token_id,
            expected_code="unknown_token",
            row_exists=True,
        ),
        _revoke_denied(
            engine,
            org.other_admin,
            2_000_000_777,
            expected_code="unknown_token",
            row_exists=False,
        ),
    ]
    # Same subject class cannot distinguish "foreign org token exists" from
    # "no such token": identical code, message and exception context.
    assert {err.code for err in errors} == {"unknown_token"}
    assert len({str(err) for err in errors}) == 1
    assert len({repr(err.context) for err in errors}) == 1
    assert _snapshot(engine, foreign_token.token_id) == before
    assert _snapshot(engine, foreign_owned.token_id) is not None
    for requested in (foreign_token.token_id, 2_000_000_777):
        _single_revoke_reject_audit(
            engine,
            principal=org.other_admin,
            reason="unknown_token",
            requested_token_id=requested,
        )


def test_revoke_non_admin_cannot_enumerate_tokens(
    engine: Engine, org: Org
) -> None:
    org_token = issue(engine, org, now=BASE_NOW)
    admin_token = issue(engine, org, employee_id=org.admin_id, now=BASE_NOW)
    other_org_token = issue(
        engine,
        org,
        principal=org.other_admin,
        employee_id=org.foreign_target_id,
        now=BASE_NOW,
    )
    before = _snapshot(engine, org_token.token_id)
    before_admin = _snapshot(engine, admin_token.token_id)
    before_other = _snapshot(engine, other_org_token.token_id)

    # Same-org user without permission: foreign existing, missing, another's.
    for principal, cases in (
        (
            org.no_perm,
            [
                (other_org_token.token_id, True),
                (2_000_000_778, False),
                (org_token.token_id, True),
            ],
        ),
        (
            org.target,
            [
                (other_org_token.token_id, True),
                (2_000_000_778, False),
                (admin_token.token_id, True),
            ],
        ),
    ):
        errors = [
            _revoke_denied(
                engine,
                principal,
                target_id,
                expected_code="permission_denied",
                row_exists=exists,
            )
            for target_id, exists in cases
        ]
        assert {err.code for err in errors} == {"permission_denied"}
        assert len({str(err) for err in errors}) == 1
        assert len({repr(err.context) for err in errors}) == 1
        for target_id, _exists in cases:
            _single_revoke_reject_audit(
                engine,
                principal=principal,
                reason="permission_denied",
                requested_token_id=target_id,
            )

    assert _snapshot(engine, org_token.token_id) == before
    assert _snapshot(engine, admin_token.token_id) == before_admin
    assert _snapshot(engine, other_org_token.token_id) == before_other


def test_rotate_concurrent_update_branch_audits_without_caller_rollback(
    engine: Engine, org: Org
) -> None:
    old = issue(engine, org, ttl=3600, now=BASE_NOW)
    before = _snapshot(engine, old.token_id)
    pending_name = f"P1C-1 pending rotate {secrets.token_hex(6)}"
    with _ZeroRowcountSession(
        engine, expire_on_commit=False, autoflush=False
    ) as session:
        pending = Company(name=pending_name)
        session.add(pending)
        with pytest.raises(HubTokenRejectedError) as excinfo:
            rotate_token(
                session,
                presented_token=old.plaintext_token,
                audience="hub",
                now=BASE_NOW + timedelta(seconds=60),
            )
        err = excinfo.value
        assert_rejection_code(err)
        assert err.code == "concurrent_update"
        assert pending in session.new
        assert not any(
            isinstance(obj, HubToken)
            for obj in list(session.new)
            + list(session.dirty)
            + list(session.deleted)
        )
        rows = _rejection_audits(
            engine,
            reason="concurrent_update",
            operation="rotate",
            token_id=old.token_id,
            match_token_id=True,
        )
        assert len(rows) == 1
        assert rows[0].actor_id is None
        session.rollback()
    assert _snapshot(engine, old.token_id) == before
    assert _token_count(engine) == 1
    with Session(engine) as observer:
        assert (
            observer.scalar(
                select(func.count())
                .select_from(Company)
                .where(Company.name == pending_name)
            )
            == 0
        )


def test_revoke_concurrent_update_branch_audits_without_caller_rollback(
    engine: Engine, org: Org
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    before = _snapshot(engine, issued.token_id)
    with _ZeroRowcountSession(engine, expire_on_commit=False) as session:
        with pytest.raises(HubTokenRejectedError) as excinfo:
            revoke_token(
                session,
                principal=org.admin,
                token_id=issued.token_id,
                reason="manual",
                now=BASE_NOW + timedelta(seconds=30),
            )
        err = excinfo.value
        assert_rejection_code(err)
        assert err.code == "concurrent_update"
        rows = _rejection_audits(
            engine,
            reason="concurrent_update",
            operation="revoke",
            token_id=issued.token_id,
            match_token_id=True,
        )
        assert len(rows) == 1
        assert rows[0].actor_id == org.admin_id
        session.rollback()
    assert _snapshot(engine, issued.token_id) == before
    assert _token_count(engine) == 1


def test_rotate_twice_preserves_original_issuer_and_holder_actor(
    engine: Engine, org: Org
) -> None:
    first = issue(engine, org, ttl=7200, now=BASE_NOW)
    with Session(engine) as session:
        second = rotate_token(
            session,
            presented_token=first.plaintext_token,
            audience="hub",
            now=BASE_NOW + timedelta(seconds=60),
        )
        session.commit()
    with Session(engine) as session:
        third = rotate_token(
            session,
            presented_token=second.plaintext_token,
            audience="hub",
            now=BASE_NOW + timedelta(seconds=120),
        )
        session.commit()
    assert second.issued_by_employee_id == org.admin_id
    assert third.issued_by_employee_id == org.admin_id
    assert third.rotated_from_token_id == second.token_id
    assert second.rotated_from_token_id == first.token_id
    rows = [
        row
        for row in _hub_audits(engine)
        if row.action == AUDIT_ACTION_ROTATED
        and row.resource_id in {str(second.token_id), str(third.token_id)}
    ]
    assert len(rows) == 2
    assert all(row.actor_id == org.target_id for row in rows)
    assert all(row.details["issued_by_employee_id"] == org.admin_id for row in rows)


# --- concurrency: deterministic stale read ------------------------------------


def test_stale_verify_then_concurrent_revoke_blocks_rotate(
    engine: Engine, org: Org
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    rotated_at = BASE_NOW + timedelta(seconds=100)
    with Session(engine) as reader, Session(engine) as revoker:
        # Reader sees the token as valid (old state).
        first = verify_token(
            reader,
            presented_token=issued.plaintext_token,
            audience="hub",
            used_audit="caller",
            now=BASE_NOW + timedelta(seconds=10),
        )
        assert_verify_decision(first)
        assert first.allowed is True

        # Another session revokes and commits while the reader's view is stale.
        revoke_token(
            revoker,
            principal=org.admin,
            token_id=issued.token_id,
            reason="manual",
            now=BASE_NOW + timedelta(seconds=50),
        )
        revoker.commit()

        # Reader now attempts to rotate using its stale view: row lock re-read
        # sees the revocation and rejects; no new token is created.
        with pytest.raises(HubTokenRejectedError) as excinfo:
            rotate_token(
                reader,
                presented_token=issued.plaintext_token,
                audience="hub",
                now=rotated_at,
            )
        assert_rejection_code(excinfo.value)
        assert excinfo.value.code == "revoked"

    assert _token_count(engine) == 1
    stored = _token_row(engine, issued.token_id)
    assert stored is not None
    assert stored.revocation_reason == "manual"
    assert stored.revoked_at == BASE_NOW + timedelta(seconds=50)


def test_concurrent_rotate_then_stale_revoke_is_rejected(
    engine: Engine, org: Org
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    rotated_at = BASE_NOW + timedelta(seconds=100)
    with Session(engine) as reader, Session(engine) as rotator:
        first = verify_token(
            reader,
            presented_token=issued.plaintext_token,
            audience="hub",
            used_audit="caller",
            now=BASE_NOW + timedelta(seconds=10),
        )
        assert_verify_decision(first)
        assert first.allowed is True

        new = rotate_token(
            rotator,
            presented_token=issued.plaintext_token,
            audience="hub",
            now=rotated_at,
        )
        rotator.commit()

        # The stale reader tries to revoke the old token id: already rotated.
        with pytest.raises(HubTokenRejectedError) as excinfo:
            revoke_token(
                reader,
                principal=org.admin,
                token_id=issued.token_id,
                reason="manual",
                now=rotated_at + timedelta(seconds=5),
            )
        assert_rejection_code(excinfo.value)
        assert excinfo.value.code == "already_revoked"

        # A second rotation of the old token is also refused.
        with pytest.raises(HubTokenRejectedError) as second:
            rotate_token(
                reader,
                presented_token=issued.plaintext_token,
                audience="hub",
                now=rotated_at + timedelta(seconds=6),
            )
        assert_rejection_code(second.value)
        assert second.value.code == "revoked"

    # Exactly old (revoked as rotated) + new (active) exist: never "old revoked
    # without new token", never two rotations.
    assert _token_count(engine) == 2
    old_row = _token_row(engine, issued.token_id)
    new_row = _token_row(engine, new.token_id)
    assert old_row is not None and new_row is not None
    assert old_row.revoked_at == rotated_at
    assert old_row.revocation_reason == "rotated"
    assert new_row.revoked_at is None
    assert new_row.rotated_from_token_id == issued.token_id
    with Session(engine) as session:
        children = session.scalars(
            select(HubToken).where(HubToken.rotated_from_token_id == issued.token_id)
        ).all()
        assert [row.token_id for row in children] == [new.token_id]
