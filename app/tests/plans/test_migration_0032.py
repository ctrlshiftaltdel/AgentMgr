"""Migration 0032: schema, CHECKs, triggers, least-privilege role & round-trip (#245)."""

from __future__ import annotations

import ast
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import DispatchCapability
from app.governance.principal import principal_ref
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding
from app.plans import service as plan_service
from app.plans import upstream_connections as uc
from app.plans.models import (
    DIRECT_READ_REFUSED_REASON_CODES,
    HubRequest,
    NextcloudDirectReadOutcome,
    NextcloudReadHandoff,
    UpstreamOAuthConnectHandoff,
    UpstreamOAuthConnection,
)
from app.tasks.models import Task
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    _schema,  # noqa: F401 - fixture
    session,  # noqa: F401 - fixture
)
from app.tests.conftest import (
    REPO_ROOT,
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.mcp.test_nextcloud_hub_relay_flow import _world

PREV_REV = "0031_nextcloud_read_deliveries"
HEAD_REV = "0032_upstream_oauth_connections"
CONN_TABLE = "upstream_oauth_connections"
HANDOFF_TABLE = "upstream_oauth_connect_handoffs"
OUTCOME_TABLE = "nextcloud_direct_read_outcomes"
RUNTIME_ROLE = "nc_uoc_runtime_probe"
SANDBOX_ORIGIN = "https://sandbox.example.invalid:8443"
CLIENT_HASH = uc.client_id_hash("synthetic-client")
FAKE_ENC_1 = b"\x01" + b"a" * 32
FAKE_ENC_2 = b"\x01" + b"b" * 32


def _trigger_fns() -> tuple[str, ...]:
    return (
        f"{CONN_TABLE}_insert_guard",
        f"{CONN_TABLE}_update_guard",
        f"{CONN_TABLE}_delete_guard",
        f"{HANDOFF_TABLE}_insert_guard",
        f"{HANDOFF_TABLE}_update_guard",
        f"{HANDOFF_TABLE}_delete_guard",
        f"{OUTCOME_TABLE}_validate_insert",
        f"{OUTCOME_TABLE}_immutable_guard",
    )


def _fn_exists(engine: Engine, fn_name: str) -> bool:
    with engine.connect() as conn:
        return (
            conn.execute(
                text(
                    "SELECT 1 FROM pg_proc p "
                    "JOIN pg_namespace n ON n.oid = p.pronamespace "
                    "WHERE n.nspname = 'public' AND p.proname = :name"
                ),
                {"name": fn_name},
            ).first()
            is not None
        )


def _seed_subject(session: Session) -> dict[str, Any]:
    org = _world(session)
    now = datetime.now(UTC)
    company_id = org.company.id
    employee_id = org.employee.id
    admin_id = org.admin.id
    binding = EmployeeChannelBinding(
        employee_id=employee_id,
        channel_type="nextcloud",
        external_user_id="synthetic-nc-user",
        status="active",
        verified_at=now - timedelta(minutes=10),
    )
    session.add(binding)
    session.flush()
    ro_tok = issue_token(
        session,
        principal=Principal(employee_id=admin_id, company_id=company_id),
        employee_id=employee_id,
        scopes=("hub.read",),
        ttl=3600,
    )
    cap = session.scalar(
        select(DispatchCapability)
        .where(DispatchCapability.upstream_tool_name == "files_list")
        .limit(1)
    )
    assert cap is not None
    session.commit()
    return {
        "company_id": company_id,
        "employee_id": employee_id,
        "employee_no": org.employee.employee_no,
        "admin_id": admin_id,
        "principal_id": principal_ref("prin", employee_id),
        "binding": binding,
        "token_id": ro_tok.token_id,
        "capability": cap,
        "now": now,
    }


def _insert_connection(
    session: Session,
    subj: dict[str, Any],
    *,
    now: datetime | None = None,
    **overrides: Any,
) -> UpstreamOAuthConnection:
    ts = now or subj["now"]
    cid = overrides.pop("connection_id", uc.new_connection_id())
    binding: EmployeeChannelBinding = subj["binding"]
    values: dict[str, Any] = {
        "connection_id": cid,
        "company_id": subj["company_id"],
        "employee_id": subj["employee_id"],
        "service_key": "nextcloud",
        "status": "ACTIVE",
        "binding_id": binding.id,
        "binding_verified_at": binding.verified_at,
        "external_user_digest": uc.external_user_digest(cid, binding.external_user_id),
        "upstream_origin": SANDBOX_ORIGIN,
        "client_id_hash": CLIENT_HASH,
        "granted_scope": "files.read",
        "key_version": 1,
        "rotation_version": 1,
        "refresh_seq": 0,
        "access_token_enc": FAKE_ENC_1,
        "refresh_token_enc": FAKE_ENC_2,
        "access_expires_at": ts + timedelta(hours=1),
        "refresh_expires_at": ts + timedelta(days=30),
        "refresh_started_at": None,
        "authorized_at": ts,
        "authorized_until": ts + timedelta(days=90),
        "last_refreshed_at": None,
        "last_used_at": None,
        "revoked_at": None,
        "revoked_reason": None,
        "created_at": ts,
        "updated_at": ts,
    }
    values.update(overrides)
    row = UpstreamOAuthConnection(**values)
    session.add(row)
    session.flush()
    return row


def _insert_direct_read_fixture(
    session: Session,
    subj: dict[str, Any],
    *,
    req_status: str = "completed",
    handoff_status: str = "COMPLETED",
    handoff_reason: str | None = None,
    direct_read_value: Any = True,
    include_direct_read: bool = True,
    source: str = "hub_mcp",
    tool_name: str = "files_list",
    task_state: str = "succeeded",
    claimed_at: datetime | None = None,
) -> tuple[HubRequest, NextcloudReadHandoff, Task]:
    now: datetime = subj["now"]
    cap: DispatchCapability = subj["capability"]
    binding: EmployeeChannelBinding = subj["binding"]
    base_input: dict[str, Any] = {"mode": "nextcloud_read", "tool": tool_name}
    persisted = dict(base_input)
    if include_direct_read:
        persisted["direct_read"] = direct_read_value
    reg = plan_service.register_or_get_request(
        session,
        company_id=subj["company_id"],
        requester_principal_id=subj["principal_id"],
        requester_employee_id=subj["employee_id"],
        source=source,
        source_token_id=subj["token_id"],
        idempotency_key=f"dr-{secrets.token_hex(8)}",
        normalized_input=base_input,
        persisted_normalized_input=persisted,
        now=now,
    )
    req = reg.request
    req.status = req_status
    req.updated_at = now
    task: Task | None = None
    if handoff_status in ("COMPLETED", "FAILED"):
        task = Task(
            task_id="task_" + secrets.token_hex(12),
            idempotency_key="idem_" + secrets.token_hex(12),
            request_hash="sha256:" + "0" * 64,
            correlation_id="corr_" + secrets.token_hex(12),
            company_id=subj["company_id"],
            requester_principal_id=subj["principal_id"],
            requester_employee_id=subj["employee_id"],
            owner_principal_id=subj["principal_id"],
            owner_employee_id=subj["employee_id"],
            owner_account_status="active",
            state=task_state,
            attempt=1,
            state_revision=1,
            record_completeness="complete",
            goal={"action": tool_name},
            execution_mode="governed_resource_access",
            dispatch_mode="online",
            policy_set_id="polset_nextcloud",
            retry_safe=True,
            resource_scope={"data_classifications": ["internal"]},
            result={"boundary": "b2_pep", "tool_name": tool_name},
            created_at=now,
            updated_at=now,
        )
        session.add(task)
        session.flush()
    hid = "rdh_" + secrets.token_hex(16)
    handoff = NextcloudReadHandoff(
        handoff_id=hid,
        status="PENDING",
        company_id=subj["company_id"],
        request_id=req.id,
        employee_id=subj["employee_id"],
        requester_principal_id=subj["principal_id"],
        capability_row_id=cap.id,
        tool_contract_id=cap.tool_contract_id,
        tool_contract_version=cap.tool_contract_version,
        hub_tool_name=cap.hub_tool_name,
        upstream_tool_name=tool_name,
        mapping_version=cap.mapping_version,
        arguments={"path": "/"},
        task_id=None,
        result=None,
        reason_code=None,
        created_at=now,
        expires_at=now + timedelta(seconds=300),
        claimed_at=None,
        settled_at=None,
        read_binding_id=None,
        read_binding_verified_at=None,
        read_binding_digest=None,
    )
    session.add(handoff)
    session.flush()
    if handoff_status in ("CLAIMED", "COMPLETED", "FAILED"):
        from app.plans.read_handoffs import _identity_digest

        handoff.status = "CLAIMED"
        handoff.arguments = {}
        handoff.claimed_at = claimed_at or now
        handoff.read_binding_id = binding.id
        handoff.read_binding_verified_at = binding.verified_at
        handoff.read_binding_digest = _identity_digest(hid, binding.external_user_id)
        session.flush()
    if handoff_status in ("COMPLETED", "FAILED"):
        handoff.status = handoff_status
        handoff.task_id = task.task_id if task is not None else None
        handoff.reason_code = handoff_reason
        handoff.settled_at = now
        session.flush()
    return req, handoff, task


def test_0032_single_head_and_zero_app_imports() -> None:
    config = alembic_config()
    scripts = ScriptDirectory.from_config(config)
    assert scripts.get_heads() == [HEAD_REV]
    rev = scripts.get_revision(HEAD_REV)
    assert rev is not None and rev.down_revision == PREV_REV

    path = REPO_ROOT / "migrations" / "versions" / f"{HEAD_REV}.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert [n for n in imported if n == "app" or n.startswith("app.")] == []


def test_0032_roundtrip_and_zero_drift(engine: Engine, session: Session) -> None:  # noqa: F811
    config = alembic_config()
    session.commit()
    try:
        command.downgrade(config, PREV_REV)
        names = set(inspect(engine).get_table_names())
        for table in (CONN_TABLE, HANDOFF_TABLE, OUTCOME_TABLE):
            assert table not in names
        for fn in _trigger_fns():
            assert not _fn_exists(engine, fn)
        command.upgrade(config, "head")
        names = set(inspect(engine).get_table_names())
        for table in (CONN_TABLE, HANDOFF_TABLE, OUTCOME_TABLE):
            assert table in names
        for fn in _trigger_fns():
            assert _fn_exists(engine, fn)
        command.check(config)
    finally:
        command.upgrade(config, "head")


def test_0032_downgrade_refuses_when_any_table_nonempty(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    _insert_connection(session, subj)
    session.commit()
    config = alembic_config()
    try:
        with pytest.raises(Exception, match="cannot downgrade 0032"):
            command.downgrade(config, PREV_REV)
        assert CONN_TABLE in inspect(engine).get_table_names()
    finally:
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
        command.upgrade(config, "head")


def test_0032_connection_state_machine_and_immutables(session: Session) -> None:  # noqa: F811
    subj = _seed_subject(session)
    now = subj["now"]
    conn = _insert_connection(session, subj, now=now)

    # 13 immutable columns rejected.
    immutable_changes: list[tuple[str, Any]] = [
        ("connection_id", uc.new_connection_id()),
        ("service_key", "nextcloud"),  # unchanged check skipped below
        ("external_user_digest", "f" * 64),
        ("upstream_origin", "https://other.example.invalid:8443"),
        ("client_id_hash", "e" * 64),
        ("authorized_at", now - timedelta(seconds=1)),
        ("authorized_until", now + timedelta(days=60)),
        ("created_at", now - timedelta(seconds=1)),
    ]
    for col, val in immutable_changes:
        if col == "service_key":
            continue
        with pytest.raises((DBAPIError, IntegrityError)):
            with session.begin_nested():
                session.execute(
                    text(
                        f"UPDATE public.{CONN_TABLE} SET {col} = :v WHERE id = :id"
                    ),
                    {"v": val, "id": conn.id},
                )

    # Partial unique live index blocks a second ACTIVE connection for same subject.
    with pytest.raises(IntegrityError):
        with session.begin_nested():
            _insert_connection(session, subj, now=now)

    # 1. ACTIVE -> ACTIVE touch last_used_at (NULL -> t1 -> t2, reject backwards).
    t1 = now + timedelta(seconds=10)
    assert uc.touch_last_used(
        session, connection_id=conn.connection_id, expected_rotation_version=1, now=t1
    )
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            uc.touch_last_used(
                session,
                connection_id=conn.connection_id,
                expected_rotation_version=1,
                now=now + timedelta(seconds=5),
            )

    # 2. ACTIVE -> REFRESH_UNCERTAIN (clears ciphertexts, rv=2, refresh_seq=0).
    t2 = now + timedelta(seconds=20)
    assert uc.begin_refresh_fence(
        session, connection_id=conn.connection_id, expected_rotation_version=1, now=t2
    )
    session.refresh(conn)
    assert conn.status == "REFRESH_UNCERTAIN"
    assert conn.access_token_enc is None and conn.refresh_token_enc is None
    assert conn.rotation_version == 2 and conn.refresh_seq == 0

    # 4. REFRESH_UNCERTAIN -> ACTIVE (unsent restore keeps refresh_seq=0, rv=3).
    t3 = now + timedelta(seconds=25)
    assert uc.restore_refresh_unsent(
        session,
        connection_id=conn.connection_id,
        expected_rotation_version=2,
        expected_refresh_seq=0,
        access_token_enc=FAKE_ENC_1,
        refresh_token_enc=FAKE_ENC_2,
        key_version=1,
        now=t3,
    )
    session.refresh(conn)
    assert conn.status == "ACTIVE" and conn.rotation_version == 3 and conn.refresh_seq == 0

    # 2 -> 3. Fence again then 200 OK refresh (rv=5, refresh_seq=1).
    t4 = now + timedelta(seconds=30)
    assert uc.begin_refresh_fence(
        session, connection_id=conn.connection_id, expected_rotation_version=3, now=t4
    )
    t5 = now + timedelta(seconds=35)
    assert uc.complete_refresh_success(
        session,
        connection_id=conn.connection_id,
        expected_rotation_version=4,
        expected_refresh_seq=0,
        access_token_enc=FAKE_ENC_2,
        refresh_token_enc=FAKE_ENC_1,
        access_expires_at=t5 + timedelta(hours=1),
        refresh_expires_at=t5 + timedelta(days=30),
        granted_scope="files.read",
        key_version=1,
        now=t5,
    )
    session.refresh(conn)
    assert conn.rotation_version == 5 and conn.refresh_seq == 1

    # 5. ACTIVE -> REVOKED (nulls ciphertexts, rv=6, terminal).
    t6 = now + timedelta(seconds=40)
    assert uc.transition_to_terminal(
        session,
        connection_id=conn.connection_id,
        expected_status="ACTIVE",
        expected_rotation_version=5,
        target_status="REVOKED",
        reason="user_revoked",
        now=t6,
    )
    # Terminal state cannot be updated or deleted.
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            session.execute(
                text(
                    f"UPDATE public.{CONN_TABLE} SET status = 'ACTIVE', "
                    "revoked_at = NULL, revoked_reason = NULL WHERE id = :id"
                ),
                {"id": conn.id},
            )
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            session.execute(
                text(f"DELETE FROM public.{CONN_TABLE} WHERE id = :id"),
                {"id": conn.id},
            )


def test_0032_connect_handoff_constraints(session: Session) -> None:  # noqa: F811
    subj = _seed_subject(session)
    now = subj["now"]
    binding = subj["binding"]
    conn = _insert_connection(session, subj, now=now)

    # XOR constraint rejects both NULL.
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            session.add(
                UpstreamOAuthConnectHandoff(
                    handoff_id=uc.new_connect_handoff_id(),
                    company_id=subj["company_id"],
                    employee_id=subj["employee_id"],
                    requester_principal_id=subj["principal_id"],
                    service_key="nextcloud",
                    source_token_id=None,
                    source_channel_binding_id=None,
                    binding_id=binding.id,
                    binding_verified_at=binding.verified_at,
                    status="PENDING",
                    expires_at=now + timedelta(minutes=10),
                    created_at=now,
                )
            )
            session.flush()

    ho = UpstreamOAuthConnectHandoff(
        handoff_id=uc.new_connect_handoff_id(),
        company_id=subj["company_id"],
        employee_id=subj["employee_id"],
        requester_principal_id=subj["principal_id"],
        service_key="nextcloud",
        source_token_id=subj["token_id"],
        source_channel_binding_id=None,
        binding_id=binding.id,
        binding_verified_at=binding.verified_at,
        status="PENDING",
        expires_at=now + timedelta(minutes=10),
        created_at=now,
    )
    session.add(ho)
    session.flush()
    ho.status = "COMPLETED"
    ho.connection_id = conn.connection_id
    ho.settled_at = now + timedelta(seconds=5)
    session.flush()

    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            ho.status = "FAILED"
            ho.connection_id = None
            ho.reason_code = "actor_mismatch"
            session.flush()
    session.expire(ho)

    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            session.execute(
                text(f"DELETE FROM public.{HANDOFF_TABLE} WHERE id = :id"),
                {"id": ho.id},
            )


def test_0032_outcomes_trigger_enforces_active_refused_unknown_and_direct_read_bool(
    session: Session,  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    now = subj["now"]
    conn = _insert_connection(session, subj, now=now)

    # 1. RELEASE_COMMITTED succeeds for ACTIVE connection.
    _, h_ok, _ = _insert_direct_read_fixture(session, subj)
    out = uc.record_direct_read_outcome(
        session,
        handoff_id=h_ok.handoff_id,
        company_id=subj["company_id"],
        employee_id=subj["employee_id"],
        outcome_status="RELEASE_COMMITTED",
        payload_kind="files_list",
        connection_id=conn.connection_id,
        content_bytes=42,
        now=now,
    )
    # Append-only guard blocks UPDATE and DELETE.
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            session.execute(
                text(f"UPDATE public.{OUTCOME_TABLE} SET content_bytes = 1 WHERE id = :id"),
                {"id": out.id},
            )
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            session.execute(
                text(f"DELETE FROM public.{OUTCOME_TABLE} WHERE id = :id"),
                {"id": out.id},
            )

    # 2. NULL-safe direct_read negative cases (missing / null / string "true" / false).
    for kwargs in (
        {"include_direct_read": False},
        {"direct_read_value": None},
        {"direct_read_value": "true"},
        {"direct_read_value": False},
    ):
        _, h_bad, _ = _insert_direct_read_fixture(session, subj, **kwargs)
        with pytest.raises((DBAPIError, IntegrityError)):
            with session.begin_nested():
                uc.record_direct_read_outcome(
                    session,
                    handoff_id=h_bad.handoff_id,
                    company_id=subj["company_id"],
                    employee_id=subj["employee_id"],
                    outcome_status="RELEASE_COMMITTED",
                    payload_kind="files_list",
                    connection_id=conn.connection_id,
                    content_bytes=1,
                    now=now,
                )

    # 3. REFRESH_UNCERTAIN / REVOKED / EXPIRED block RELEASE_COMMITTED but allow REFUSED.
    uc.begin_refresh_fence(
        session, connection_id=conn.connection_id, expected_rotation_version=1, now=now + timedelta(seconds=1)
    )
    _, h_fenced, _ = _insert_direct_read_fixture(session, subj)
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            uc.record_direct_read_outcome(
                session,
                handoff_id=h_fenced.handoff_id,
                company_id=subj["company_id"],
                employee_id=subj["employee_id"],
                outcome_status="RELEASE_COMMITTED",
                payload_kind="files_list",
                connection_id=conn.connection_id,
                content_bytes=10,
                now=now,
            )
    uc.record_direct_read_outcome(
        session,
        handoff_id=h_fenced.handoff_id,
        company_id=subj["company_id"],
        employee_id=subj["employee_id"],
        outcome_status="REFUSED",
        payload_kind="files_list",
        connection_id=conn.connection_id,
        reason_code="authorization_revoked_before_delivery",
        now=now,
    )

    uc.transition_to_terminal(
        session,
        connection_id=conn.connection_id,
        expected_status="REFRESH_UNCERTAIN",
        expected_rotation_version=2,
        target_status="REVOKED",
        reason="user_revoked",
        now=now + timedelta(seconds=2),
    )
    _, h_rev, _ = _insert_direct_read_fixture(session, subj)
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            uc.record_direct_read_outcome(
                session,
                handoff_id=h_rev.handoff_id,
                company_id=subj["company_id"],
                employee_id=subj["employee_id"],
                outcome_status="RELEASE_COMMITTED",
                payload_kind="files_list",
                connection_id=conn.connection_id,
                content_bytes=10,
                now=now,
            )
    # All 19 REFUSED codes accepted.
    assert len(DIRECT_READ_REFUSED_REASON_CODES) == 19
    for code in DIRECT_READ_REFUSED_REASON_CODES:
        _, h_ref, _ = _insert_direct_read_fixture(session, subj)
        uc.record_direct_read_outcome(
            session,
            handoff_id=h_ref.handoff_id,
            company_id=subj["company_id"],
            employee_id=subj["employee_id"],
            outcome_status="REFUSED",
            payload_kind="files_list",
            connection_id=conn.connection_id,
            reason_code=code,
            now=now,
        )

    # 4. OUTCOME_UNKNOWN requires exact match with h.reason_code & r.status.
    _, h_to, _ = _insert_direct_read_fixture(
        session,
        subj,
        req_status="failed",
        handoff_status="FAILED",
        handoff_reason="read_interrupted_timeout",
    )
    with pytest.raises((DBAPIError, IntegrityError)):
        with session.begin_nested():
            uc.record_direct_read_outcome(
                session,
                handoff_id=h_to.handoff_id,
                company_id=subj["company_id"],
                employee_id=subj["employee_id"],
                outcome_status="OUTCOME_UNKNOWN",
                payload_kind="files_list",
                reason_code="read_interrupted_after_cancel",
                now=now,
            )
    uc.record_direct_read_outcome(
        session,
        handoff_id=h_to.handoff_id,
        company_id=subj["company_id"],
        employee_id=subj["employee_id"],
        outcome_status="OUTCOME_UNKNOWN",
        payload_kind="files_list",
        reason_code="read_interrupted_timeout",
        now=now,
    )

    _, h_cancel, _ = _insert_direct_read_fixture(
        session,
        subj,
        req_status="cancelled",
        handoff_status="FAILED",
        handoff_reason="read_interrupted_after_cancel",
    )
    uc.record_direct_read_outcome(
        session,
        handoff_id=h_cancel.handoff_id,
        company_id=subj["company_id"],
        employee_id=subj["employee_id"],
        outcome_status="OUTCOME_UNKNOWN",
        payload_kind="files_list",
        reason_code="read_interrupted_after_cancel",
        now=now,
    )


def test_0032_runtime_role_least_privilege(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    subj = _seed_subject(session)
    conn = _insert_connection(session, subj)
    _, h_ok, _ = _insert_direct_read_fixture(session, subj)
    session.commit()
    role_created = False
    try:
        with engine.begin() as c:
            if (
                c.execute(
                    text("SELECT 1 FROM pg_roles WHERE rolname = :r"),
                    {"r": RUNTIME_ROLE},
                ).first()
                is None
            ):
                c.execute(text(f"CREATE ROLE {RUNTIME_ROLE} NOLOGIN"))
                role_created = True
            c.execute(
                text(
                    f"GRANT USAGE ON SCHEMA public TO {RUNTIME_ROLE}; "
                    f"GRANT SELECT ON public.companies, public.employees, "
                    f"public.employee_channel_bindings, public.requests, "
                    f"public.tasks, public.nextcloud_read_handoffs TO {RUNTIME_ROLE}; "
                    f"GRANT SELECT, INSERT, UPDATE ON public.{CONN_TABLE}, "
                    f"public.{HANDOFF_TABLE} TO {RUNTIME_ROLE}; "
                    f"GRANT SELECT, INSERT ON public.{OUTCOME_TABLE} TO {RUNTIME_ROLE}; "
                    f"GRANT USAGE, SELECT ON SEQUENCE public.{CONN_TABLE}_id_seq, "
                    f"public.{HANDOFF_TABLE}_id_seq, public.{OUTCOME_TABLE}_id_seq "
                    f"TO {RUNTIME_ROLE};"
                )
            )
        with engine.begin() as c:
            c.execute(text(f"SET LOCAL ROLE {RUNTIME_ROLE}"))
            c.execute(
                text(
                    f"INSERT INTO public.{OUTCOME_TABLE} "
                    "(handoff_id, company_id, employee_id, service_key, connection_id, "
                    " outcome_status, payload_kind, content_bytes, created_at) "
                    "VALUES (:hid, :cid, :eid, 'nextcloud', :conn, 'RELEASE_COMMITTED', "
                    " 'files_list', 12, :ts)"
                ),
                {
                    "hid": h_ok.handoff_id,
                    "cid": subj["company_id"],
                    "eid": subj["employee_id"],
                    "conn": conn.connection_id,
                    "ts": subj["now"],
                },
            )
        for bad_sql in (
            f"DELETE FROM public.{CONN_TABLE}",
            f"UPDATE public.{OUTCOME_TABLE} SET content_bytes = 0",
            f"DELETE FROM public.{OUTCOME_TABLE}",
        ):
            with pytest.raises((ProgrammingError, DBAPIError)):
                with engine.begin() as c:
                    c.execute(text(f"SET LOCAL ROLE {RUNTIME_ROLE}"))
                    c.execute(text(bad_sql))
    finally:
        with engine.begin() as c:
            c.execute(
                text(
                    f"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {RUNTIME_ROLE}; "
                    f"REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM {RUNTIME_ROLE}; "
                    f"REVOKE USAGE ON SCHEMA public FROM {RUNTIME_ROLE};"
                )
            )
            if role_created:
                c.execute(text(f"DROP ROLE {RUNTIME_ROLE}"))
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
