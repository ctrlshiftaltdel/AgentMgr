"""Unit and DB tests for the 6-variable Nextcloud text-release gate (#245)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.governance.nextcloud_text_release_gate import (
    ENV_TEXT_RELEASE_COMPANY_ID,
    ENV_TEXT_RELEASE_EMPLOYEE_ID,
    ENV_TEXT_RELEASE_ENABLED,
    ENV_TEXT_RELEASE_SANDBOX_URL,
    ENV_TEXT_RELEASE_TEST_UID,
    ENV_TEXT_RELEASE_TOKEN_ID,
    TextReleaseGate,
    is_dedicated_readonly_token,
    is_sole_verified_nextcloud_binding,
    text_release_gate_from_env,
    url_matches_sandbox_origin,
    validate_text_release_env,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.identity.models import EmployeeChannelBinding, HubToken
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    _schema,  # noqa: F401 - fixture
    session,  # noqa: F401 - fixture
)
from app.tests.governance.helpers import make_org

SANDBOX = "https://sandbox.example.invalid:8443"
TEST_UID = "synthetic-test-uid"


def _valid_env(**overrides: str | None) -> dict[str, str]:
    env: dict[str, str] = {
        ENV_TEXT_RELEASE_ENABLED: "true",
        ENV_TEXT_RELEASE_SANDBOX_URL: SANDBOX,
        ENV_TEXT_RELEASE_COMPANY_ID: "1",
        ENV_TEXT_RELEASE_EMPLOYEE_ID: "2",
        ENV_TEXT_RELEASE_TEST_UID: TEST_UID,
        ENV_TEXT_RELEASE_TOKEN_ID: "3",
    }
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def test_validate_env_cleanly_disabled() -> None:
    assert validate_text_release_env({}) == (None, None)
    assert validate_text_release_env({ENV_TEXT_RELEASE_ENABLED: ""}) == (None, None)
    assert validate_text_release_env({ENV_TEXT_RELEASE_ENABLED: "false"}) == (None, None)
    assert validate_text_release_env({ENV_TEXT_RELEASE_ENABLED: " FALSE "}) == (None, None)
    assert text_release_gate_from_env({}) is None


def test_validate_env_valid_and_normalized() -> None:
    gate, error = validate_text_release_env(
        _valid_env(**{ENV_TEXT_RELEASE_SANDBOX_URL: SANDBOX + "/"})
    )
    assert error is None
    assert gate == TextReleaseGate(
        sandbox_url=SANDBOX,
        company_id=1,
        employee_id=2,
        test_uid=TEST_UID,
        token_id=3,
    )
    rendered = repr(gate)
    assert SANDBOX not in rendered
    assert TEST_UID not in rendered


@pytest.mark.parametrize(
    ("key", "value"),
    [
        (ENV_TEXT_RELEASE_ENABLED, "yes"),
        (ENV_TEXT_RELEASE_ENABLED, "<enabled>"),
        (ENV_TEXT_RELEASE_SANDBOX_URL, None),
        (ENV_TEXT_RELEASE_SANDBOX_URL, "http://sandbox.example.invalid:8443"),
        (ENV_TEXT_RELEASE_SANDBOX_URL, "https://user:pass" + "@sandbox.example.invalid:8443"),
        (ENV_TEXT_RELEASE_SANDBOX_URL, "https://sandbox.example.invalid:8443/sub"),
        (ENV_TEXT_RELEASE_SANDBOX_URL, "https://sandbox.example.invalid:8443?x=1"),
        (ENV_TEXT_RELEASE_SANDBOX_URL, "https://sandbox.example.invalid:8443#frag"),
        (ENV_TEXT_RELEASE_SANDBOX_URL, "https://<sandbox-host>:8443"),
        (ENV_TEXT_RELEASE_COMPANY_ID, None),
        (ENV_TEXT_RELEASE_COMPANY_ID, "0"),
        (ENV_TEXT_RELEASE_COMPANY_ID, "-1"),
        (ENV_TEXT_RELEASE_COMPANY_ID, "abc"),
        (ENV_TEXT_RELEASE_COMPANY_ID, "<id>"),
        (ENV_TEXT_RELEASE_COMPANY_ID, "١"),
        (ENV_TEXT_RELEASE_EMPLOYEE_ID, None),
        (ENV_TEXT_RELEASE_EMPLOYEE_ID, "0"),
        (ENV_TEXT_RELEASE_TOKEN_ID, None),
        (ENV_TEXT_RELEASE_TOKEN_ID, "0"),
        (ENV_TEXT_RELEASE_TOKEN_ID, "1.0"),
        (ENV_TEXT_RELEASE_TEST_UID, None),
        (ENV_TEXT_RELEASE_TEST_UID, "   "),
        (ENV_TEXT_RELEASE_TEST_UID, "<uid>"),
        (ENV_TEXT_RELEASE_TEST_UID, "uid\x00bad"),
        (ENV_TEXT_RELEASE_TEST_UID, "uid\u202ebad"),
        (ENV_TEXT_RELEASE_TEST_UID, "uid\ud800bad"),
    ],
)
def test_validate_env_rejects_invalid_without_echoing(
    key: str, value: str | None
) -> None:
    gate, error = validate_text_release_env(_valid_env(**{key: value}))
    assert gate is None
    assert error is not None
    assert text_release_gate_from_env(_valid_env(**{key: value})) is None
    if value and len(value.strip()) >= 3:
        assert value.strip() not in error


def test_url_matches_sandbox_origin() -> None:
    assert url_matches_sandbox_origin(
        "https://sandbox.example.invalid:8443/apps/oidc/authorize?a=1",
        SANDBOX,
    )
    assert url_matches_sandbox_origin(
        "https://SANDBOX.EXAMPLE.INVALID:443/token",
        "https://sandbox.example.invalid",
    )
    assert not url_matches_sandbox_origin(
        "https://sandbox.example.invalid:9443/token",
        SANDBOX,
    )
    assert not url_matches_sandbox_origin(
        "http://sandbox.example.invalid:8443/token",
        SANDBOX,
    )
    assert not url_matches_sandbox_origin(
        "https://other.example.invalid:8443/token",
        SANDBOX,
    )
    assert not url_matches_sandbox_origin(
        "https://u:p" + "@sandbox.example.invalid:8443/token",
        SANDBOX,
    )
    assert not url_matches_sandbox_origin(
        "https://sandbox.example.invalid:8443/token#frag",
        SANDBOX,
    )


def test_sole_verified_nextcloud_binding(session: Session) -> None:  # noqa: F811
    org = make_org(session)
    uid = "nc-" + uuid.uuid4().hex[:8]
    assert (
        is_sole_verified_nextcloud_binding(
            session, employee_id=org.employee.id, test_uid=uid
        )
        is None
    )

    unverified = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="nextcloud",
        external_user_id=uid,
        verified_at=None,
        status="active",
    )
    session.add(unverified)
    session.commit()
    assert (
        is_sole_verified_nextcloud_binding(
            session, employee_id=org.employee.id, test_uid=uid
        )
        is None
    )

    unverified.verified_at = datetime.now(UTC)
    session.commit()
    assert (
        is_sole_verified_nextcloud_binding(
            session, employee_id=org.employee.id, test_uid="wrong-uid"
        )
        is None
    )
    matched = is_sole_verified_nextcloud_binding(
        session, employee_id=org.employee.id, test_uid=uid
    )
    assert matched is not None and matched.id == unverified.id

    second = EmployeeChannelBinding(
        employee_id=org.employee.id,
        channel_type="nextcloud",
        external_user_id="nc-other",
        verified_at=datetime.now(UTC),
        status="active",
    )
    session.add(second)
    session.commit()
    assert (
        is_sole_verified_nextcloud_binding(
            session, employee_id=org.employee.id, test_uid=uid
        )
        is None
    )


def test_dedicated_readonly_token_exact_constraints(
    session: Session,  # noqa: F811
) -> None:
    org = make_org(session)
    admin = Principal(employee_id=org.admin.id, company_id=org.company.id)
    now = datetime.now(UTC)

    dedicated = issue_token(
        session,
        principal=admin,
        employee_id=org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
        now=now,
    )
    peer_ro = issue_token(
        session,
        principal=admin,
        employee_id=org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
        now=now,
    )
    wider = issue_token(
        session,
        principal=admin,
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
        now=now,
    )
    session.commit()

    gate = TextReleaseGate(
        sandbox_url=SANDBOX,
        company_id=org.company.id,
        employee_id=org.employee.id,
        test_uid=TEST_UID,
        token_id=dedicated.token_id,
    )

    assert is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=dedicated.token_id,
        source_channel_binding_id=None,
        now=now,
    )
    # Exact expiry boundary is rejected.
    assert not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=dedicated.token_id,
        source_channel_binding_id=None,
        now=dedicated.expires_at,
    )
    # Peer read-only token and wider token are rejected.
    assert not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=peer_ro.token_id,
        source_channel_binding_id=None,
        now=now,
    )
    assert not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=wider.token_id,
        source_channel_binding_id=None,
        now=now,
    )
    # Channel-binding origin is rejected even with matching token_id.
    assert not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=dedicated.token_id,
        source_channel_binding_id=99,
        now=now,
    )

    # Duplicate scopes array ["hub.read", "hub.read"] is rejected (hub_tokens
    # makes scopes immutable on UPDATE, so insert a synthetic row directly).
    dup_tok = HubToken(
        token_hash="d" * 64,
        company_id=org.company.id,
        employee_id=org.employee.id,
        audience="hub",
        scopes=["hub.read", "hub.read"],
        issued_by_employee_id=org.admin.id,
        issued_at=now,
        expires_at=now + timedelta(seconds=3600),
    )
    session.add(dup_tok)
    session.commit()
    dup_gate = TextReleaseGate(
        sandbox_url=SANDBOX,
        company_id=org.company.id,
        employee_id=org.employee.id,
        test_uid=TEST_UID,
        token_id=dup_tok.token_id,
    )
    assert not is_dedicated_readonly_token(
        session,
        gate=dup_gate,
        token_id=dup_tok.token_id,
        source_channel_binding_id=None,
        now=now,
    )

    # Inactive employee/company fail closed.
    session.execute(
        update(Employee)
        .where(Employee.id == org.employee.id)
        .values(status="inactive")
    )
    session.commit()
    assert not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=dedicated.token_id,
        source_channel_binding_id=None,
        now=now,
    )

    session.execute(
        update(Employee)
        .where(Employee.id == org.employee.id)
        .values(status="active")
    )
    session.execute(
        update(Company)
        .where(Company.id == org.company.id)
        .values(status="suspended")
    )
    session.commit()
    assert not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=dedicated.token_id,
        source_channel_binding_id=None,
        now=now,
    )

    session.execute(
        update(Company)
        .where(Company.id == org.company.id)
        .values(status="active")
    )
    revoke_token(
        session,
        principal=admin,
        token_id=dedicated.token_id,
        reason="test_revoked",
        now=now + timedelta(seconds=1),
    )
    session.commit()
    assert not is_dedicated_readonly_token(
        session,
        gate=gate,
        token_id=dedicated.token_id,
        source_channel_binding_id=None,
        now=now + timedelta(seconds=2),
    )
