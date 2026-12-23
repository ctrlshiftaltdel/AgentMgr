"""Database-level guard tests for ``hub_tokens`` (triggers and CHECK constraints).

Proves the database itself rejects row DELETE, immutable column updates,
second / cleared revocation and invalid rows -- independent of the service
layer.  Also checks trigger error messages never echo row content (digest).
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.db.models.organization import Employee
from app.identity.hub_tokens import hash_token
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


def _row_snapshot(engine: Engine, token_id: int) -> dict[str, Any] | None:
    with Session(engine) as session:
        row = session.get(HubToken, token_id)
        if row is None:
            return None
        return {
            "token_id": row.token_id,
            "token_hash": row.token_hash,
            "company_id": row.company_id,
            "employee_id": row.employee_id,
            "audience": row.audience,
            "scopes": list(row.scopes),
            "issued_by_employee_id": row.issued_by_employee_id,
            "issued_at": row.issued_at,
            "expires_at": row.expires_at,
            "rotated_from_token_id": row.rotated_from_token_id,
            "revoked_at": row.revoked_at,
            "revocation_reason": row.revocation_reason,
            "revoked_by_employee_id": row.revoked_by_employee_id,
        }


def _failed_sql(engine: Engine, sql: str, params: dict[str, Any] | None = None) -> DBAPIError:
    with pytest.raises(DBAPIError) as excinfo:
        with engine.begin() as connection:
            connection.execute(text(sql), params or {})
    return excinfo.value


def _assert_trigger_message_safe(exc: DBAPIError, original_digest: str) -> None:
    original = exc.orig
    server_message = str(original) if original is not None else str(exc)
    assert "hub_tokens" in server_message
    # Trigger messages report only table / rule / column name -- never values.
    assert original_digest not in server_message
    assert "DETAIL:" not in server_message


# --- DELETE is rejected -------------------------------------------------------


def test_db_rejects_row_delete(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    before = _row_snapshot(engine, issued.token_id)
    exc = _failed_sql(
        engine,
        "DELETE FROM hub_tokens WHERE token_id = :id",
        {"id": issued.token_id},
    )
    _assert_trigger_message_safe(exc, hash_token(issued.plaintext_token))
    assert "cannot be deleted" in str(exc.orig)
    assert _row_snapshot(engine, issued.token_id) == before


# --- immutable columns --------------------------------------------------------


def test_db_rejects_immutable_column_updates(engine: Engine, org: Org) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    second = issue(engine, org, now=BASE_NOW)
    original_digest = hash_token(issued.plaintext_token)
    before = _row_snapshot(engine, issued.token_id)
    assert before is not None

    new_digest = hash_token(secrets.token_urlsafe(32))
    updates: list[tuple[str, dict[str, Any]]] = [
        ("token_hash = :token_hash", {"token_hash": new_digest}),
        ("company_id = :company_id", {"company_id": org.other_company_id}),
        ("employee_id = :employee_id", {"employee_id": org.foreign_target_id}),
        ("audience = 'other'", {}),
        ("scopes = '[\"other.scope\"]'::jsonb", {}),
        ("issued_by_employee_id = :by", {"by": org.other_admin_id}),
        ("issued_at = issued_at + interval '1 second'", {}),
        ("expires_at = expires_at + interval '1 second'", {}),
        (
            "rotated_from_token_id = :rotated",
            {"rotated": second.token_id},
        ),
        ("token_id = :new_id", {"new_id": issued.token_id + 1_000_000}),
    ]
    for assignment, params in updates:
        exc = _failed_sql(
            engine,
            f"UPDATE hub_tokens SET {assignment} WHERE token_id = :id",
            {"id": issued.token_id, **params},
        )
        server_message = str(exc.orig)
        assert "immutable" in server_message or "revocation" in server_message
        _assert_trigger_message_safe(exc, original_digest)
        assert _row_snapshot(engine, issued.token_id) == before


def test_db_rejects_update_without_setting_revocation(
    engine: Engine, org: Org
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    before = _row_snapshot(engine, issued.token_id)
    exc = _failed_sql(
        engine,
        "UPDATE hub_tokens SET revocation_reason = 'manual' WHERE token_id = :id",
        {"id": issued.token_id},
    )
    assert "revocation" in str(exc.orig)
    assert _row_snapshot(engine, issued.token_id) == before


# --- revocation is write-once -------------------------------------------------


def test_db_allows_first_revocation_then_rejects_any_further_update(
    engine: Engine, org: Org
) -> None:
    issued = issue(engine, org, now=BASE_NOW)
    original_digest = hash_token(issued.plaintext_token)
    revoked_at = datetime.now(UTC)

    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE hub_tokens SET revoked_at = :revoked_at, "
                "revocation_reason = 'manual', revoked_by_employee_id = :by "
                "WHERE token_id = :id"
            ),
            {
                "revoked_at": revoked_at,
                "by": org.admin_id,
                "id": issued.token_id,
            },
        )

    stored = _row_snapshot(engine, issued.token_id)
    assert stored is not None
    assert stored["revocation_reason"] == "manual"
    assert stored["revoked_by_employee_id"] == org.admin_id
    assert stored["revoked_at"] is not None

    further: list[tuple[str, dict[str, Any]]] = [
        (
            "revocation_reason = 'other'",
            {},
        ),
        (
            "revoked_at = revoked_at + interval '1 second'",
            {},
        ),
        (
            "revoked_by_employee_id = :by",
            {"by": org.target_id},
        ),
        (
            "revoked_at = NULL, revocation_reason = NULL, "
            "revoked_by_employee_id = NULL",
            {},
        ),
        (
            "token_hash = :token_hash",
            {"token_hash": hash_token(secrets.token_urlsafe(32))},
        ),
    ]
    for assignment, params in further:
        exc = _failed_sql(
            engine,
            f"UPDATE hub_tokens SET {assignment} WHERE token_id = :id",
            {"id": issued.token_id, **params},
        )
        server_message = str(exc.orig)
        assert "already revoked" in server_message or "immutable" in server_message
        _assert_trigger_message_safe(exc, original_digest)
        assert _row_snapshot(engine, issued.token_id) == stored


# --- CHECK constraints / uniqueness / RESTRICT foreign keys -------------------


def _insert_sql(overrides: dict[str, Any] | None = None) -> tuple[str, dict[str, Any]]:
    values: dict[str, Any] = {
        "token_hash": hash_token(secrets.token_urlsafe(32)),
        "company_id": None,
        "employee_id": None,
        "audience": "hub",
        "scopes": '["hub.read"]',
        "issued_by_employee_id": None,
        "issued_at": datetime.now(UTC) - timedelta(hours=1),
        "expires_at": datetime.now(UTC) + timedelta(hours=1),
        "rotated_from_token_id": None,
        "revoked_at": None,
        "revocation_reason": None,
        "revoked_by_employee_id": None,
    }
    if overrides:
        values.update(overrides)
    sql = (
        "INSERT INTO hub_tokens (token_hash, company_id, employee_id, audience, "
        "scopes, issued_by_employee_id, issued_at, expires_at, "
        "rotated_from_token_id, revoked_at, revocation_reason, "
        "revoked_by_employee_id) VALUES (:token_hash, :company_id, :employee_id, "
        ":audience, CAST(:scopes AS jsonb), :issued_by_employee_id, :issued_at, "
        ":expires_at, :rotated_from_token_id, :revoked_at, :revocation_reason, "
        ":revoked_by_employee_id)"
    )
    return sql, values


def _base_values(org: Org, **overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "company_id": org.company_id,
        "employee_id": org.target_id,
        "issued_by_employee_id": org.admin_id,
    }
    values.update(overrides)
    return values


@pytest.mark.parametrize(
    "overrides",
    [
        {"token_hash": "a" * 63},
        {"token_hash": "g" * 64},
        {"token_hash": "A" * 64},
        {"audience": "other"},
        {"scopes": "[]"},
        {"scopes": '"hub.read"'},
        {"scopes": "[1, 2]"},
        {"scopes": '["hub.read", 2]'},
        {
            "issued_at": datetime(2026, 1, 1, 12, 0, tzinfo=UTC),
            "expires_at": datetime(2026, 1, 1, 12, 0, tzinfo=UTC),
        },
        {
            "issued_at": datetime(2026, 1, 1, 12, 0, tzinfo=UTC),
            "expires_at": datetime(2026, 1, 1, 11, 0, tzinfo=UTC),
        },
        {
            "revoked_at": datetime(2026, 1, 1, 12, 10, tzinfo=UTC),
            "revocation_reason": None,
        },
        {"revocation_reason": "manual"},
        {
            "revoked_at": datetime(2026, 1, 1, 12, 10, tzinfo=UTC),
            "revocation_reason": "Bad Reason",
        },
    ],
)
def test_db_rejects_invalid_rows(
    engine: Engine, org: Org, overrides: dict[str, Any]
) -> None:
    sql, values = _insert_sql(_base_values(org, **overrides))
    with pytest.raises(DBAPIError):
        with engine.begin() as connection:
            connection.execute(text(sql), values)


def test_db_rejects_revoked_by_without_revocation(engine: Engine, org: Org) -> None:
    sql, values = _insert_sql(
        _base_values(org, revoked_by_employee_id=org.admin_id)
    )
    with pytest.raises(DBAPIError):
        with engine.begin() as connection:
            connection.execute(text(sql), values)


def test_db_unique_token_hash_and_rotated_from(engine: Engine, org: Org) -> None:
    digest = hash_token(secrets.token_urlsafe(32))
    sql, values = _insert_sql(_base_values(org, token_hash=digest))
    with engine.begin() as connection:
        connection.execute(text(sql), values)
    with pytest.raises(DBAPIError):
        with engine.begin() as connection:
            connection.execute(text(sql), values)

    first = issue(engine, org, now=BASE_NOW)
    sql2, values2 = _insert_sql(
        _base_values(org, rotated_from_token_id=first.token_id)
    )
    with engine.begin() as connection:
        connection.execute(text(sql2), values2)
    with pytest.raises(DBAPIError):
        with engine.begin() as connection:
            connection.execute(text(sql2), values2)


def test_db_foreign_key_restricts_referenced_employee_delete(
    engine: Engine, org: Org
) -> None:
    issue(engine, org, now=BASE_NOW)
    with pytest.raises(DBAPIError):
        with engine.begin() as connection:
            connection.execute(
                text("DELETE FROM employees WHERE id = :id"),
                {"id": org.target_id},
            )
    with Session(engine) as session:
        assert session.get(Employee, org.target_id) is not None
        token = session.scalar(select(HubToken))
        assert token is not None
