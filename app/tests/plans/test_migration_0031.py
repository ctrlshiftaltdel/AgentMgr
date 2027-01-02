"""Migration 0031: schema, CHECKs, triggers, least-privilege role & round-trip (#245)."""

from __future__ import annotations

import ast
import json
import secrets
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from app.identity.models import EmployeeChannelBinding, HubToken
from app.plans.models import (
    DECLINED_REASON_CODE,
    REFUSED_REASON_CODES,
    HubRequest,
    NextcloudReadHandoff,
)
from app.plans.nextcloud_requests import (
    NextcloudRelayConfig,
    configure_nextcloud_relay,
)
from app.tasks.models import Task
from app.tests.api.conftest import engine  # noqa: F401 - fixture
from app.tests.api.test_nextcloud_requests import (
    _body,
    _schema,  # noqa: F401 - fixture
    _submit,
    _token,
    session,  # noqa: F401 - fixture
)
from app.tests.conftest import (
    REPO_ROOT,
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.mcp.test_nextcloud_hub_relay_flow import (
    ORIGIN,
    _hub_and_relay,
    _open_relay,
)

TABLE = "nextcloud_read_deliveries"
PREV_REV = "0030_nextcloud_read_handoffs"
TARGET_REV = "0031_nextcloud_read_deliveries"
HEAD_REV = "0032_upstream_oauth_connections"
RUNTIME_ROLE = "nc_delivery_runtime_probe"
_TRIGGER_FNS = (
    "nextcloud_read_deliveries_insert_guard",
    "nextcloud_read_deliveries_update_guard",
    "nextcloud_read_deliveries_delete_guard",
)
_SAMPLE_PAYLOAD = {"service": "nextcloud_mcp", "path": "/synthetic.txt", "text": "ok"}


def _seed_completed_handoff(
    engine: Engine,
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    *,
    key: str = "nc-0031-seed",
    raw_scopes: list[str] | None = None,
) -> tuple[str, datetime]:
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
        # Issue a read-only token so hub_tokens.scopes == ["hub.read"], or insert
        # raw_scopes directly to exercise non-normalized / wider token triggers.
        from app.identity.authorization import Principal
        from app.identity.hub_tokens import hash_token, issue_token

        company_id, employee_id, admin_id = session.execute(
            text(
                "SELECT company_id, employee_id, issued_by_employee_id "
                "FROM hub_tokens LIMIT 1"
            )
        ).one()
        if raw_scopes is None:
            ro_token: object = issue_token(
                session,
                principal=Principal(employee_id=admin_id, company_id=company_id),
                employee_id=employee_id,
                scopes=("hub.read",),
                ttl=3600,
            )
        else:
            now = datetime.now(UTC)
            plaintext = secrets.token_urlsafe(32)
            tok = HubToken(
                token_hash=hash_token(plaintext),
                company_id=company_id,
                employee_id=employee_id,
                audience="hub",
                scopes=list(raw_scopes),
                issued_by_employee_id=admin_id,
                issued_at=now,
                expires_at=now + timedelta(seconds=3600),
            )
            session.add(tok)
            session.flush()
            ro_token = SimpleNamespace(plaintext_token=plaintext, token_id=tok.token_id)
        session.commit()
        resp = _submit(hub, ro_token, _body(key, tool="nextcloud.files.list"))
        assert resp.status_code == 200, resp.text
        handoff_id = resp.json()["read"]["handoff_id"]
        opened = _open_relay(browser, resp.json()["read"]["url"])
        assert opened.headers["X-AgentMgr-AWeb-Result"] == "completed", opened.text
        settled_at = session.execute(
            text(
                "SELECT settled_at FROM nextcloud_read_handoffs "
                "WHERE handoff_id = :hid"
            ),
            {"hid": handoff_id},
        ).scalar_one()
        session.commit()
        return handoff_id, settled_at


def _insert_sql(session: Session, **overrides: object) -> None:
    params: dict[str, object] = {
        "handoff_id": overrides.pop("handoff_id"),
        "payload_kind": "files_list",
        "status": "AVAILABLE",
        "payload": json.dumps(_SAMPLE_PAYLOAD),
        "reason_code": None,
        "content_bytes": len(json.dumps(_SAMPLE_PAYLOAD, separators=(",", ":")).encode()),
        "created_at": None,
        "expires_at": None,
        "purged_at": None,
    }
    params.update(overrides)
    session.execute(
        text(
            "INSERT INTO public.nextcloud_read_deliveries "
            "(handoff_id, payload_kind, status, payload, reason_code, "
            " content_bytes, created_at, expires_at, purged_at) "
            "VALUES (:handoff_id, :payload_kind, :status, "
            "CAST(:payload AS jsonb), :reason_code, :content_bytes, "
            ":created_at, :expires_at, :purged_at)"
        ),
        params,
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


def _trigger_attached(engine: Engine, trigger: str) -> bool:
    with engine.connect() as conn:
        return (
            conn.execute(
                text(
                    "SELECT 1 FROM pg_trigger "
                    "WHERE tgrelid = 'public.nextcloud_read_deliveries'::regclass "
                    "AND tgname = :trigger AND NOT tgisinternal"
                ),
                {"trigger": trigger},
            ).first()
            is not None
        )


def test_0031_single_head_and_frozen() -> None:
    config = alembic_config()
    scripts = ScriptDirectory.from_config(config)
    assert scripts.get_heads() == [HEAD_REV]
    rev = scripts.get_revision(TARGET_REV)
    assert rev is not None and rev.down_revision == PREV_REV

    path = REPO_ROOT / "migrations" / "versions" / "0031_nextcloud_read_deliveries.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert [name for name in imported if name == "app" or name.startswith("app.")] == []


def test_0031_roundtrip_and_zero_drift(
    engine: Engine, session: Session  # noqa: F811
) -> None:
    config = alembic_config()
    session.commit()
    try:
        command.downgrade(config, PREV_REV)
        assert TABLE not in inspect(engine).get_table_names()
        for fn in _TRIGGER_FNS:
            assert not _fn_exists(engine, fn)
        command.upgrade(config, "head")
        assert TABLE in inspect(engine).get_table_names()
        for fn in _TRIGGER_FNS:
            assert _fn_exists(engine, fn)
        command.check(config)
    finally:
        command.upgrade(config, "head")


def test_0031_downgrade_refuses_non_empty(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at = _seed_completed_handoff(engine, session, monkeypatch)
    _insert_sql(
        session,
        handoff_id=handoff_id,
        status="DECLINED",
        payload=None,
        reason_code=DECLINED_REASON_CODE,
        content_bytes=0,
        created_at=settled_at,
        expires_at=None,
        purged_at=None,
    )
    session.commit()
    config = alembic_config()
    try:
        with pytest.raises(Exception, match="cannot downgrade 0031"):
            command.downgrade(config, PREV_REV)
        assert TABLE in inspect(engine).get_table_names()
    finally:
        with engine.begin() as conn:
            conn.execute(text(f"TRUNCATE TABLE public.{TABLE} RESTART IDENTITY CASCADE"))
        command.upgrade(config, "head")


def test_0031_not_null_and_state_shape_checks(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at = _seed_completed_handoff(engine, session, monkeypatch)
    expires_at = settled_at + timedelta(seconds=300)

    # Required NOT NULL columns.
    for col in ("handoff_id", "payload_kind", "status", "content_bytes", "created_at"):
        with pytest.raises((IntegrityError, DBAPIError)):
            with session.begin_nested():
                _insert_sql(
                    session,
                    **{
                        "handoff_id": handoff_id,
                        "created_at": settled_at,
                        "expires_at": expires_at,
                        col: None,
                    },
                )

    # AVAILABLE shape failures.
    bad_available = [
        {"content_bytes": 0},
        {"content_bytes": 65537},
        {"payload": None},
        {"payload": json.dumps(["not-an-object"])},
        {"payload": json.dumps({"pad": "a" * 82000})},
        {"expires_at": None},
        {"expires_at": settled_at},
        {"expires_at": settled_at + timedelta(seconds=301)},
        {"purged_at": settled_at},
        {"reason_code": "user_declined"},
    ]
    for override in bad_available:
        with pytest.raises((IntegrityError, DBAPIError)):
            with session.begin_nested():
                kw: dict[str, object] = {
                    "handoff_id": handoff_id,
                    "created_at": settled_at,
                    "expires_at": expires_at,
                }
                kw.update(override)
                _insert_sql(session, **kw)

    # DECLINED shape failures (including explicit NULL reason_code).
    bad_declined = [
        {"reason_code": None},
        {"reason_code": "unsupported_mime"},
        {"reason_code": "unregistered_reason"},
        {"content_bytes": 1},
    ]
    for override in bad_declined:
        with pytest.raises((IntegrityError, DBAPIError)):
            with session.begin_nested():
                kw = {
                    "handoff_id": handoff_id,
                    "status": "DECLINED",
                    "payload": None,
                    "content_bytes": 0,
                    "reason_code": DECLINED_REASON_CODE,
                    "created_at": settled_at,
                    "expires_at": None,
                    "purged_at": None,
                }
                kw.update(override)
                _insert_sql(session, **kw)

    # REFUSED shape failures (including explicit NULL reason_code).
    bad_refused = [
        {"reason_code": None},
        {"reason_code": DECLINED_REASON_CODE},
        {"reason_code": "unregistered_reason"},
        {"content_bytes": 1},
    ]
    for override in bad_refused:
        with pytest.raises((IntegrityError, DBAPIError)):
            with session.begin_nested():
                kw = {
                    "handoff_id": handoff_id,
                    "status": "REFUSED",
                    "payload": None,
                    "content_bytes": 0,
                    "reason_code": "unsupported_mime",
                    "created_at": settled_at,
                    "expires_at": None,
                    "purged_at": None,
                }
                kw.update(override)
                _insert_sql(session, **kw)

    # Valid DECLINED row accepted inside savepoint.
    with session.begin_nested() as sp:
        _insert_sql(
            session,
            handoff_id=handoff_id,
            status="DECLINED",
            payload=None,
            content_bytes=0,
            reason_code=DECLINED_REASON_CODE,
            created_at=settled_at,
            expires_at=None,
            purged_at=None,
        )
        sp.rollback()

    # Every one of the 13 closed-set REFUSED codes is accepted.
    for code in REFUSED_REASON_CODES:
        with session.begin_nested() as sp:
            _insert_sql(
                session,
                handoff_id=handoff_id,
                status="REFUSED",
                payload=None,
                content_bytes=0,
                reason_code=code,
                created_at=settled_at,
                expires_at=None,
                purged_at=None,
            )
            sp.rollback()


def test_0031_insert_update_delete_triggers(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at = _seed_completed_handoff(engine, session, monkeypatch)
    expires_at = settled_at + timedelta(seconds=300)

    # Direct insert of EXPIRED / PURGED forbidden.
    for bad_status in ("EXPIRED", "PURGED"):
        with pytest.raises(DBAPIError, match="cannot start expired or purged"):
            with session.begin_nested():
                _insert_sql(
                    session,
                    handoff_id=handoff_id,
                    status=bad_status,
                    payload=None,
                    content_bytes=10,
                    created_at=settled_at,
                    expires_at=expires_at,
                    purged_at=settled_at,
                )

    # payload_kind mismatch rejected.
    with pytest.raises(DBAPIError, match="handoff provenance mismatch"):
        with session.begin_nested():
            _insert_sql(
                session,
                handoff_id=handoff_id,
                payload_kind="files_read",
                created_at=settled_at,
                expires_at=expires_at,
            )

    # Window boundary trigger checks (M-R7-2).
    bad_windows = [
        {"created_at": settled_at - timedelta(seconds=1), "expires_at": expires_at},
        {
            "created_at": settled_at + timedelta(seconds=120),
            "expires_at": expires_at,
        },
        {
            "created_at": settled_at + timedelta(seconds=60),
            "expires_at": settled_at + timedelta(seconds=301),
        },
        {
            "created_at": settled_at + timedelta(seconds=119),
            "expires_at": settled_at + timedelta(seconds=420),
        },
    ]
    for override in bad_windows:
        with pytest.raises((DBAPIError, IntegrityError)):
            with session.begin_nested():
                _insert_sql(session, handoff_id=handoff_id, **override)

    # Revoked dedicated token rejected by trigger.
    from app.identity.authorization import Principal
    from app.identity.hub_tokens import revoke_token

    req_row = session.scalar(select(HubRequest).limit(1))
    orig_tok = session.get(HubToken, req_row.source_token_id)
    with session.begin_nested() as sp:
        revoke_token(
            session,
            principal=Principal(
                employee_id=orig_tok.issued_by_employee_id,
                company_id=orig_tok.company_id,
            ),
            token_id=orig_tok.token_id,
            reason="test_revoked",
            now=settled_at + timedelta(seconds=1),
        )
        with pytest.raises(DBAPIError, match="token not eligible"):
            with session.begin_nested():
                _insert_sql(
                    session,
                    handoff_id=handoff_id,
                    created_at=settled_at,
                    expires_at=expires_at,
                )
        sp.rollback()

    # Cancelled request (abnormal DB state fixture) rejected.
    with session.begin_nested() as sp:
        session.execute(update(HubRequest).values(status="cancelled"))
        with pytest.raises(DBAPIError, match="request not eligible"):
            with session.begin_nested():
                _insert_sql(
                    session,
                    handoff_id=handoff_id,
                    created_at=settled_at,
                    expires_at=expires_at,
                )
        sp.rollback()

    # Inactive / re-verified binding rejected.
    with session.begin_nested() as sp:
        session.execute(
            update(EmployeeChannelBinding).values(
                verified_at=datetime.now(UTC) + timedelta(seconds=5)
            )
        )
        with pytest.raises(DBAPIError, match="binding not eligible"):
            with session.begin_nested():
                _insert_sql(
                    session,
                    handoff_id=handoff_id,
                    created_at=settled_at,
                    expires_at=expires_at,
                )
        sp.rollback()

    # Valid boundary insert succeeds (created_at == settled_at, expires_at == +300s).
    _insert_sql(
        session,
        handoff_id=handoff_id,
        created_at=settled_at,
        expires_at=expires_at,
    )
    session.commit()

    # Immutable column update rejected.
    with pytest.raises(DBAPIError, match="immutable columns cannot change"):
        with session.begin_nested():
            session.execute(
                text(
                    "UPDATE public.nextcloud_read_deliveries "
                    "SET content_bytes = content_bytes + 1 "
                    "WHERE handoff_id = :hid"
                ),
                {"hid": handoff_id},
            )

    # Illegal transition rejected (mutate only non-immutable columns).
    with pytest.raises(DBAPIError, match="transition AVAILABLE -> EXPIRED"):
        with session.begin_nested():
            session.execute(
                text(
                    "UPDATE public.nextcloud_read_deliveries "
                    "SET status = 'EXPIRED', payload = NULL "
                    "WHERE handoff_id = :hid"
                ),
                {"hid": handoff_id},
            )

    # DELETE rejected.
    with pytest.raises(DBAPIError, match="cannot be deleted"):
        with session.begin_nested():
            session.execute(
                text(
                    "DELETE FROM public.nextcloud_read_deliveries "
                    "WHERE handoff_id = :hid"
                ),
                {"hid": handoff_id},
            )

    # Valid AVAILABLE -> EXPIRED transition clears payload.
    session.execute(
        text(
            "UPDATE public.nextcloud_read_deliveries "
            "SET status = 'EXPIRED', payload = NULL, purged_at = :pat "
            "WHERE handoff_id = :hid"
        ),
        {"hid": handoff_id, "pat": settled_at + timedelta(seconds=305)},
    )
    session.commit()

    # Subsequent EXPIRED -> PURGED transition rejected.
    with pytest.raises(DBAPIError, match="transition EXPIRED -> PURGED"):
        with session.begin_nested():
            session.execute(
                text(
                    "UPDATE public.nextcloud_read_deliveries "
                    "SET status = 'PURGED' WHERE handoff_id = :hid"
                ),
                {"hid": handoff_id},
            )


@pytest.mark.parametrize(
    "bad_scopes",
    [["hub.read", "hub.read"], ["hub.read", "hub.write"]],
    ids=["duplicate_hub_read", "wider_hub_write"],
)
def test_0031_trigger_rejects_duplicate_and_wider_scopes(
    engine: Engine,
    session: Session,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    bad_scopes: list[str],
) -> None:
    handoff_id, settled_at = _seed_completed_handoff(
        engine,
        session,
        monkeypatch,
        key="nc-0031-bad-scope-" + ("dup" if len(bad_scopes[1]) == 8 else "wide"),
        raw_scopes=bad_scopes,
    )
    expires_at = settled_at + timedelta(seconds=300)
    with pytest.raises(DBAPIError, match="token not eligible"):
        with session.begin_nested():
            _insert_sql(
                session,
                handoff_id=handoff_id,
                created_at=settled_at,
                expires_at=expires_at,
            )


def test_0031_runtime_role_least_privilege(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    handoff_id, settled_at = _seed_completed_handoff(engine, session, monkeypatch)
    expires_at = settled_at + timedelta(seconds=300)
    role_created = False
    try:
        with engine.begin() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_roles WHERE rolname = :r"),
                {"r": RUNTIME_ROLE},
            ).first()
            if exists is None:
                conn.execute(text(f"CREATE ROLE {RUNTIME_ROLE} NOLOGIN"))
                role_created = True
            conn.execute(
                text(
                    f"GRANT USAGE ON SCHEMA public TO {RUNTIME_ROLE}; "
                    f"GRANT SELECT ON public.nextcloud_read_handoffs, "
                    f"public.requests, public.tasks, public.hub_tokens, "
                    f"public.employee_channel_bindings TO {RUNTIME_ROLE}; "
                    f"GRANT SELECT, INSERT, UPDATE ON public.{TABLE} "
                    f"TO {RUNTIME_ROLE}; "
                    f"GRANT USAGE ON SEQUENCE public.{TABLE}_id_seq "
                    f"TO {RUNTIME_ROLE};"
                )
            )

        with engine.begin() as conn:
            conn.execute(text(f"SET LOCAL ROLE {RUNTIME_ROLE}"))
            payload = json.dumps(_SAMPLE_PAYLOAD)
            conn.execute(
                text(
                    f"INSERT INTO public.{TABLE} "
                    "(handoff_id, payload_kind, status, payload, content_bytes, "
                    " created_at, expires_at) "
                    "VALUES (:hid, 'files_list', 'AVAILABLE', CAST(:p AS jsonb), "
                    " :cb, :cat, :eat)"
                ),
                {
                    "hid": handoff_id,
                    "p": payload,
                    "cb": len(payload.encode()),
                    "cat": settled_at,
                    "eat": expires_at,
                },
            )
            assert (
                conn.execute(text(f"SELECT count(*) FROM public.{TABLE}")).scalar_one()
                == 1
            )
            conn.execute(
                text(
                    f"UPDATE public.{TABLE} "
                    "SET status = 'PURGED', payload = NULL, purged_at = :pat "
                    "WHERE handoff_id = :hid"
                ),
                {"hid": handoff_id, "pat": settled_at + timedelta(seconds=5)},
            )

        for ddl in (
            f"DELETE FROM public.{TABLE}",
            f"DROP TRIGGER trg_{TABLE}_insert_guard ON public.{TABLE}",
            f"ALTER TABLE public.{TABLE} ALTER COLUMN content_bytes DROP NOT NULL",
        ):
            with pytest.raises((ProgrammingError, DBAPIError)):
                with engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL ROLE {RUNTIME_ROLE}"))
                    conn.execute(text(ddl))

        assert _trigger_attached(engine, f"trg_{TABLE}_insert_guard")
    finally:
        with engine.begin() as conn:
            conn.execute(
                text(
                    f"REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public "
                    f"FROM {RUNTIME_ROLE}; "
                    f"REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public "
                    f"FROM {RUNTIME_ROLE}; "
                    f"REVOKE USAGE ON SCHEMA public FROM {RUNTIME_ROLE};"
                )
            )
            if role_created:
                conn.execute(text(f"DROP ROLE {RUNTIME_ROLE}"))
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
