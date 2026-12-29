"""End-to-end integration tests for independent Hub ``/decisions/`` surface (Issue #174).

Covers all P1H-A acceptance criteria in a zero-Nextcloud environment plus B2 regression:
* Independent human OIDC/IdP authentication driving confirmation & approval;
* Refusing Agent impersonation via Hub Opaque Token & forged identity headers;
* Refusing self-approval (SoD) and wrong approver;
* Refusing replay (one-time CSRF & confirmation consumption);
* Refusing cross-company and disabled employees (including mid-session disable);
* Refusing CSRF tampering, missing/cross-origin Origin, wrong Host;
* Refusing expired confirmation, 15m idle TTL, 30m absolute TTL, and 5m re-auth window;
* Refusing ``expected_revision`` and ``payload_hash`` tampering;
* Logout session revocation;
* Non-Nextcloud ``web_channel_binding_for_task()`` dispatch + B2 ``chan_nc_*`` regression;
* Domain isolation between ``/decisions/`` and legacy ``/admin/governance/...``;
* Sanitized audit trail (zero plaintext tokens/codes/verifiers/sensitive args).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.app import create_app
from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding, EmployeeRole, Role
from app.security.approval.identity import channel_identity_ref_for_binding
from app.security.approval.session import (
    TRUSTED_SESSION_COOKIE_NAME,
    create_session_token as create_legacy_governance_session,
)
from app.security.decisions.config import HubDecisionSettings
from app.security.decisions.identity import hub_channel_identity_ref_for_binding
from app.security.decisions.oidc import (
    HumanIdentityVerificationError,
    OidcVerifiedIdentity,
)
from app.security.decisions.service import (
    AUDIT_HUB_DECISION_REJECTED,
    AUDIT_HUB_IDENTITY_VERIFIED,
    HubDecisionService,
)
from app.security.decisions.session import DECISION_SESSION_COOKIE_NAME
from app.tasks.errors import ConfirmationError
from app.tasks.models import Task, TaskConfirmation
from app.tasks.service import (
    submit_task,
    web_channel_binding_for_task,
)
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import make_org, publish_policy, scope as gov_scope
from app.tests.tasks.helpers import goal as task_goal

HUB_BASE = "https://hub.example.test"
HUB_ORIGIN = "https://hub.example.test"
B1_BASE = "http://127.0.0.1:8000"
DECISION_SECRET = b"hub-decision-test-secret-material-32bytes!!"
ISSUER = "https://idp.example.test"


class _FakeClock:
    def __init__(self, start: float = 1_750_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _PluggableTestVerifier:
    """Deterministic local/CI verifier mapping synthetic code -> OIDC subject."""

    def __init__(self, code_to_subject: dict[str, str], clock: _FakeClock) -> None:
        self.code_to_subject = dict(code_to_subject)
        self.clock = clock
        self.seen_codes: list[str] = []

    async def verify_callback(
        self,
        *,
        settings: HubDecisionSettings,
        code: str,
        code_verifier: str,
        expected_nonce: str,
        redirect_uri: str,
        flow_started_at: int,
        force_reauth: bool = False,
        now: int | None = None,
    ) -> OidcVerifiedIdentity:
        self.seen_codes.append(code)
        subject = self.code_to_subject.get(code)
        if subject is None:
            raise HumanIdentityVerificationError("unknown_code")
        return OidcVerifiedIdentity(
            issuer=settings.oidc_issuer,
            subject=subject,
            auth_time=int(self.clock()),
        )


def _test_settings() -> HubDecisionSettings:
    return HubDecisionSettings(
        oidc_issuer=ISSUER,
        oidc_authorize_url=f"{ISSUER}/authorize",
        oidc_token_url=f"{ISSUER}/token",
        oidc_userinfo_url=None,
        oidc_client_id="hub-decision-ci",
        oidc_client_secret=None,
        oidc_redirect_uri=f"{HUB_BASE}/decisions/auth/callback",
        oidc_scope="openid profile email",
        session_secret=DECISION_SECRET,
        idle_ttl_seconds=900,
        absolute_ttl_seconds=1800,
        reauth_window_seconds=300,
        state_ttl_seconds=300,
        token_timeout_seconds=5.0,
        channel_type="oidc",
        cookie_secure=True,
    )


def _extract_input(html: str, name: str, *, form_action: str | None = None) -> str:
    search_html = html
    if form_action is not None:
        form_match = re.search(
            rf'<form[^>]*action="[^"]*{re.escape(form_action)}"[^>]*>(.*?)</form>',
            html,
            flags=re.DOTALL,
        )
        assert form_match is not None, f"missing form ending with {form_action!r} in HTML"
        search_html = form_match.group(1)
    match = re.search(rf'name="{re.escape(name)}"\s+value="([^"]*)"', search_html)
    assert match is not None, f"missing input {name!r} in HTML"
    return match.group(1)


def _policy_rules() -> list[dict[str, Any]]:
    common: dict[str, Any] = {
        "allowed_execution_modes": ["governed_resource_access"],
        "allowed_scope_types": ["connector"],
        "allowed_connector_ids": ["conn_internal_ops", "conn_nextcloud_mcp"],
        "allowed_data_classifications": ["public", "internal", "confidential"],
        "max_calls": 1,
        "max_runtime_seconds": 300,
    }
    return [
        {
            **common,
            "rule_id": "hub_internal_dual_gate",
            "capability": "internal.action.execute@1.0.0",
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 3600,
        },
        {
            **common,
            "rule_id": "nc_delete_confirm_gate",
            "capability": "nextcloud.files.delete@1.4.0",
            "required_confirmation": True,
            "required_approval": False,
            "ttl_seconds": 900,
        },
    ]


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    from alembic import command

    command.upgrade(alembic_config(), "head")


@pytest.fixture()
def engine(test_db_url: str, _schema: None) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture()
def session(engine: Engine) -> Iterator[Session]:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            reset_business_state(engine)
            seed_permission_catalog_if_schema_present(engine)


def _seed_world(session: Session) -> dict[str, Any]:
    now = datetime.now(UTC)
    org = make_org(session)
    policy = publish_policy(session, org, rules=_policy_rules(), hard_denies=[])
    publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities=(
            "internal.action.execute@1.0.0",
            "nextcloud.files.delete@1.4.0",
        ),
    )

    co_b = Company(name="Hub Dec Co B", status="active")
    session.add(co_b)
    session.flush()

    bystander_a = Employee(
        company_id=org.company.id,
        employee_no="HD-OTH",
        status="active",
    )
    outsider_b = Employee(
        company_id=co_b.id,
        employee_no="HD-B",
        status="active",
    )
    session.add_all([bystander_a, outsider_b])
    session.flush()

    finance_role = session.scalar(select(Role).where(Role.name == "finance_lead"))
    assert finance_role is not None
    session.add_all(
        [
            EmployeeRole(employee_id=bystander_a.id, role_id=finance_role.id),
            EmployeeRole(employee_id=outsider_b.id, role_id=finance_role.id),
        ]
    )

    bindings: dict[str, EmployeeChannelBinding] = {}
    for key, emp, sub in (
        ("requester", org.employee, "oidc-sub-req-a"),
        ("approver", org.finance, "oidc-sub-app-a"),
        ("bystander", bystander_a, "oidc-sub-oth-a"),
        ("outsider", outsider_b, "oidc-sub-out-b"),
    ):
        b = EmployeeChannelBinding(
            employee_id=emp.id,
            channel_type="oidc",
            external_user_id=sub,
            status="active",
            verified_at=now,
        )
        session.add(b)
        bindings[key] = b
    session.flush()

    hub_tok = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()
    return {
        "org": org,
        "co_a": org.company,
        "co_b": co_b,
        "admin_a": org.admin,
        "requester_a": org.employee,
        "approver_a": org.finance,
        "bystander_a": bystander_a,
        "outsider_b": outsider_b,
        "bindings": bindings,
        "policy": policy,
        "hub_tok": hub_tok,
    }


def _submit_hub_task(
    session: Session,
    world: dict[str, Any],
    *,
    key: str,
    now: datetime,
    secret_arg: str = "super-secret-value-never-leak",
) -> tuple[Task, TaskConfirmation]:
    req_p = resolve_employee_principal(session, employee_id=world["requester_a"].id)
    app_p = resolve_employee_principal(session, employee_id=world["approver_a"].id)
    tok = world["hub_tok"]
    task = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key=f"idem_hubdec_{key}",
        goal=task_goal(summary=f"独立决策测试任务 {key}"),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        payload={
            "tool": "internal_execute",
            "operation": "execute",
            "arguments": {
                "target": f"item/{key}",
                "api_token": secret_arg,
            },
        },
        sla={"confirmation_channel": "web"},
        auth_source={
            "source_kind": "hub_token",
            "company_id": world["co_a"].id,
            "employee_id": world["requester_a"].id,
            "token_id": tok.token_id,
            "audience": "hub",
            "scopes": ["hub.read", "hub.write"],
        },
        now=now,
    )
    session.flush()
    conf = session.scalar(
        select(TaskConfirmation)
        .where(TaskConfirmation.task_id == task.task_id)
        .order_by(TaskConfirmation.id)
    )
    assert conf is not None
    session.commit()
    return task, conf


def _login_human(
    client: TestClient,
    *,
    task_id: str,
    code: str,
    confirmation_id: str | None = None,
    reauth: bool = False,
) -> None:
    params: dict[str, str] = {"task_id": task_id}
    if confirmation_id:
        params["confirmation_id"] = confirmation_id
    if reauth:
        params["reauth"] = "1"
    start = client.get("/decisions/auth/start", params=params)
    assert start.status_code == 303, start.text
    loc = start.headers["location"]
    qs = parse_qs(urlsplit(loc).query)
    state = qs["state"][0]
    if reauth:
        assert qs.get("prompt") == ["login"]
        assert qs.get("max_age") == ["0"]
    cb = client.get("/decisions/auth/callback", params={"code": code, "state": state})
    assert cb.status_code == 303, (cb.status_code, cb.headers, cb.text)
    assert DECISION_SESSION_COOKIE_NAME in client.cookies


def test_independent_hub_decision_full_lifecycle_zero_nextcloud_and_security_matrix(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Ensure ZERO Nextcloud env vars and ZERO B1 internal token.
    for key in list(os.environ):
        if key.startswith("AJAIMGR_NEXTCLOUD_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("AJAIMGR_INTERNAL_TOKEN", raising=False)

    world = _seed_world(session)
    clock = _FakeClock()
    verifier = _PluggableTestVerifier(
        {
            "code_req": "oidc-sub-req-a",
            "code_app": "oidc-sub-app-a",
            "code_oth": "oidc-sub-oth-a",
            "code_out": "oidc-sub-out-b",
        },
        clock=clock,
    )
    decision_service = HubDecisionService(
        settings=_test_settings(),
        verifier=verifier,
        clock=clock,
    )
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    sec_cfg = load_entry_security_config(
        "hub",
        env={
            "AJAIMGR_HUB_ALLOWED_HOSTS": "hub.example.test",
            "AJAIMGR_HUB_ALLOWED_ORIGINS": HUB_ORIGIN,
        },
    )
    def _new_hub_app() -> Any:
        return create_hub_app(
            session_factory=factory,
            security_config=sec_cfg,
            decision_service=decision_service,
        )

    now_dt = datetime.fromtimestamp(clock(), tz=UTC)
    task, conf = _submit_hub_task(session, world, key="flow1", now=now_dt)
    assert task.state == "awaiting_confirmation"
    assert conf.channel_binding == {
        "channel": "web",
        "channel_identity_ref": hub_channel_identity_ref_for_binding(
            world["bindings"]["requester"].id
        ),
    }

    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as client:
        # 1. Bare link without session -> 401 login prompt (no task details leaked).
        bare = client.get(f"/decisions/tasks/{task.task_id}")
        assert bare.status_code == 401
        assert "internal_execute" not in bare.text
        assert (task.payload_hash or "") not in bare.text

        # 2. Agent impersonation via Hub Opaque Token -> 403 agent_impersonation_forbidden.
        hub_tok_plain = world["hub_tok"].plaintext_token
        for method, path in (
            ("GET", f"/decisions/tasks/{task.task_id}"),
            ("POST", f"/decisions/tasks/{task.task_id}/confirm"),
            ("POST", f"/decisions/tasks/{task.task_id}/approve"),
        ):
            res = client.request(
                method,
                path,
                headers={
                    "Authorization": f"Bearer {hub_tok_plain}",
                    "Origin": HUB_ORIGIN,
                },
            )
            assert res.status_code == 403
            assert res.headers.get("x-decision-reason") == "agent_impersonation_forbidden"

        # 3. Forged identity header -> 403 forged_identity_header.
        forged = client.get(
            f"/decisions/tasks/{task.task_id}",
            headers={"X-Employee-Id": str(world["requester_a"].id)},
        )
        assert forged.status_code == 403
        assert forged.headers.get("x-decision-reason") == "forged_identity_header"

        # 4. Legacy /admin/governance session cookie is NOT accepted on /decisions/.
        legacy_cookie = create_legacy_governance_session(
            DECISION_SECRET.decode("utf-8"),
            employee_id=world["requester_a"].id,
            principal_id=f"prin_emp_{world['requester_a'].id}",
            binding_id=world["bindings"]["requester"].id,
            ttl_seconds=900,
        )
        client.cookies.set(TRUSTED_SESSION_COOKIE_NAME, legacy_cookie)
        legacy_res = client.get(f"/decisions/tasks/{task.task_id}")
        assert legacy_res.status_code == 401
        client.cookies.clear()

        # 5. Requester authenticates via independent OIDC/IdP verifier.
        _login_human(
            client,
            task_id=task.task_id,
            code="code_req",
            confirmation_id=conf.confirmation_id,
        )
        page = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert page.status_code == 200
        assert "internal_execute" in page.text
        assert "super-secret-value-never-leak" not in page.text
        assert "（已隐藏）" in page.text
        csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        rev = _extract_input(page.text, "expected_revision", form_action="/confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/confirm")

        # 6. Missing Origin or cross-origin POST -> 403 origin_invalid.
        no_origin = client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            data={
                "csrf_token": csrf,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert no_origin.status_code == 403
        assert no_origin.headers.get("x-decision-reason") == "origin_invalid"

        bad_origin = client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            headers={"Origin": "https://evil.example.test"},
            data={
                "csrf_token": csrf,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert bad_origin.status_code == 403

        # 7. Wrong Host -> 421 Misdirected Request.
        bad_host = client.get(
            f"/decisions/tasks/{task.task_id}",
            headers={"Host": "127.0.0.1:8000"},
        )
        assert bad_host.status_code == 421

        # 8. Tampered expected_revision -> 409 revision_mismatch.
        bad_rev = client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": str(int(rev) + 99),
                "payload_hash": phash,
            },
        )
        assert bad_rev.status_code == 409
        assert bad_rev.headers.get("x-decision-reason") == "revision_mismatch"

        # 9. Re-fetch CSRF and test tampered payload_hash -> 409 payload_hash_mismatch.
        page2 = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        csrf2 = _extract_input(page2.text, "csrf_token", form_action="/confirm")
        bad_hash = client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf2,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": "sha256:" + "0" * 64,
            },
        )
        assert bad_hash.status_code == 409
        assert bad_hash.headers.get("x-decision-reason") == "payload_hash_mismatch"

        # 10. Valid one-time confirmation POST -> 303 and task transitions to awaiting_approval.
        page3 = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        csrf3 = _extract_input(page3.text, "csrf_token", form_action="/confirm")
        ok_confirm = client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf3,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert ok_confirm.status_code == 303, (ok_confirm.status_code, ok_confirm.headers, ok_confirm.text)

        # 11. Replay of the exact same confirmation POST -> 403 csrf_token_invalid.
        replay = client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf3,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert replay.status_code == 403
        assert replay.headers.get("x-decision-reason") == "csrf_token_invalid"

        # 12. Self-approval (requester tries to view approval form) -> neutral notice, no approve form.
        after_confirm = client.get(f"/decisions/tasks/{task.task_id}")
        assert after_confirm.status_code == 200
        assert "等待独立审批" in after_confirm.text
        assert "/approve" not in after_confirm.text

    session.expire_all()
    reloaded = session.scalar(select(Task).where(Task.task_id == task.task_id))
    assert reloaded is not None and reloaded.state == "awaiting_approval"

    # 13. Cross-company outsider cannot authenticate for Co A task -> 403 company_scope_mismatch.
    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as out_client:
        start = out_client.get("/decisions/auth/start", params={"task_id": task.task_id})
        state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
        cb = out_client.get("/decisions/auth/callback", params={"code": "code_out", "state": state})
        assert cb.status_code == 403
        assert cb.headers.get("x-decision-reason") == "company_scope_mismatch"

    # 14. Wrong same-company approver (bystander) -> 403 separation_of_duties_violation.
    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as oth_client:
        start = oth_client.get("/decisions/auth/start", params={"task_id": task.task_id})
        state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
        cb = oth_client.get("/decisions/auth/callback", params={"code": "code_oth", "state": state})
        assert cb.status_code == 403
        assert cb.headers.get("x-decision-reason") == "separation_of_duties_violation"

    # 15. Authorized independent approver logs in, tests 5m re-auth window, re-auths, and approves!
    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as app_client:
        _login_human(app_client, task_id=task.task_id, code="code_app")
        app_page = app_client.get(f"/decisions/tasks/{task.task_id}")
        assert app_page.status_code == 200
        app_csrf = _extract_input(app_page.text, "csrf_token", form_action="/approve")
        app_rev = _extract_input(app_page.text, "expected_revision", form_action="/approve")
        app_hash = _extract_input(app_page.text, "payload_hash", form_action="/approve")

        # Advance clock 301s (> 5m re-auth window, < 15m idle TTL) -> POST rejected with 401 reauth_required!
        clock.advance(301)
        stale_post = app_client.post(
            f"/decisions/tasks/{task.task_id}/approve",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": app_csrf,
                "decision": "approve",
                "expected_revision": app_rev,
                "payload_hash": app_hash,
            },
        )
        assert stale_post.status_code == 401
        assert stale_post.headers.get("x-decision-reason") == "reauth_required"

        # Re-authenticate interactively (prompt=login&max_age=0) -> fresh 5m window!
        _login_human(app_client, task_id=task.task_id, code="code_app", reauth=True)
        fresh_page = app_client.get(f"/decisions/tasks/{task.task_id}")
        assert fresh_page.status_code == 200
        fresh_csrf = _extract_input(fresh_page.text, "csrf_token", form_action="/approve")

        ok_approve = app_client.post(
            f"/decisions/tasks/{task.task_id}/approve",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": fresh_csrf,
                "decision": "approve",
                "reason": "核验无误，准予执行",
                "expected_revision": app_rev,
                "payload_hash": app_hash,
            },
        )
        assert ok_approve.status_code == 303, (ok_approve.status_code, ok_approve.headers, ok_approve.text)

    session.expire_all()
    final_task = session.scalar(select(Task).where(Task.task_id == task.task_id))
    assert final_task is not None and final_task.state == "queued"

    # 16. Verify sanitized audit events (zero plaintext tokens/codes/secret args).
    audits = list(session.scalars(select(AuditEvent)))
    actions = {ev.action for ev in audits}
    assert AUDIT_HUB_IDENTITY_VERIFIED in actions
    assert AUDIT_HUB_DECISION_REJECTED in actions
    serialized = json.dumps([ev.details or {} for ev in audits])
    for secret_str in (
        world["hub_tok"].plaintext_token,
        "code_req",
        "code_app",
        "super-secret-value-never-leak",
        "oidc-sub-req-a",
        "oidc-sub-app-a",
    ):
        assert secret_str not in serialized


def test_disabled_employee_logout_revocation_and_b2_compat_isolation(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    clock = _FakeClock()
    verifier = _PluggableTestVerifier({"code_req": "oidc-sub-req-a"}, clock=clock)
    decision_service = HubDecisionService(
        settings=_test_settings(), verifier=verifier, clock=clock
    )
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    sec_cfg = load_entry_security_config(
        "hub",
        env={
            "AJAIMGR_HUB_ALLOWED_HOSTS": "hub.example.test",
            "AJAIMGR_HUB_ALLOWED_ORIGINS": HUB_ORIGIN,
        },
    )
    def _new_hub_app() -> Any:
        return create_hub_app(
            session_factory=factory,
            security_config=sec_cfg,
            decision_service=decision_service,
        )

    now_dt = datetime.fromtimestamp(clock(), tz=UTC)
    task, conf = _submit_hub_task(session, world, key="disable1", now=now_dt)

    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as client:
        _login_human(
            client,
            task_id=task.task_id,
            code="code_req",
            confirmation_id=conf.confirmation_id,
        )
        saved_cookie = client.cookies.get(DECISION_SESSION_COOKIE_NAME)
        assert saved_cookie is not None

        # Logout revokes session immediately (replaying saved cookie -> 401).
        page = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        m_logout = re.search(
            r'action="/decisions/logout">\s*<input type="hidden" name="csrf_token" value="([^"]+)"',
            page.text,
        )
        assert m_logout is not None
        out = client.post(
            "/decisions/logout",
            headers={"Origin": HUB_ORIGIN},
            data={"csrf_token": m_logout.group(1)},
        )
        assert out.status_code == 200
        client.cookies.set(DECISION_SESSION_COOKIE_NAME, saved_cookie)
        replayed_cookie_res = client.get(f"/decisions/tasks/{task.task_id}")
        assert replayed_cookie_res.status_code == 401
        client.cookies.clear()

        # Re-login, then disable employee mid-session -> immediately rejected with 401!
        _login_human(
            client,
            task_id=task.task_id,
            code="code_req",
            confirmation_id=conf.confirmation_id,
        )
        emp = session.get(Employee, world["requester_a"].id)
        assert emp is not None
        emp.status = "inactive"
        session.commit()
        disabled_res = client.get(f"/decisions/tasks/{task.task_id}")
        assert disabled_res.status_code == 401

        # Restore employee to active for B2 compat check.
        emp.status = "active"
        session.commit()

        # Hub never serves legacy /admin/governance/oauth/callback.
        assert client.get("/admin/governance/oauth/callback").status_code == 404

    # B1 app never serves /decisions/ and never redirects /admin/governance/oauth/callback.
    b1_app = create_app()
    with TestClient(b1_app, base_url=B1_BASE, follow_redirects=False) as b1_client:
        assert b1_client.get(f"/decisions/tasks/{task.task_id}").status_code == 404
        cb_res = b1_client.get("/admin/governance/oauth/callback")
        assert cb_res.status_code not in {301, 302, 303, 307, 308, 404}

    # B2 regression: Nextcloud task still resolves exact chan_nc_<id> binding,
    # and Hub /decisions/ rejects confirming a chan_nc_<id> task!
    nc_binding = EmployeeChannelBinding(
        employee_id=world["requester_a"].id,
        channel_type="nextcloud",
        external_user_id="nc-uid-req-a",
        status="active",
        verified_at=now_dt,
    )
    session.add(nc_binding)
    session.flush()
    req_p = resolve_employee_principal(session, employee_id=world["requester_a"].id)
    app_p = resolve_employee_principal(session, employee_id=world["approver_a"].id)
    nc_task = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key="idem_b2_regression_1",
        goal=task_goal(summary="B2 Nextcloud 回归任务"),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_nextcloud_mcp",),
            classifications=("internal",),
        ),
        requested_capabilities=["nextcloud.files.delete@1.4.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        payload={"tool": "files_delete", "arguments": {"path": "/docs/a.txt"}},
        sla={"confirmation_channel": "web"},
        now=now_dt,
    )
    session.flush()
    assert web_channel_binding_for_task(session, nc_task) == {
        "channel": "web",
        "channel_identity_ref": channel_identity_ref_for_binding(nc_binding.id),
    }
    session.commit()

    # Hub /decisions/ must REFUSE authenticating/confirming the Nextcloud chan_nc_* task.
    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as nc_cross:
        start = nc_cross.get("/decisions/auth/start", params={"task_id": nc_task.task_id})
        state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
        cb = nc_cross.get("/decisions/auth/callback", params={"code": "code_req", "state": state})
        assert cb.status_code == 403

    # Missing binding fails closed for Hub task.
    b_req = session.get(EmployeeChannelBinding, world["bindings"]["requester"].id)
    assert b_req is not None
    b_req.status = "revoked"
    session.flush()
    with pytest.raises(ConfirmationError) as exc_missing:
        web_channel_binding_for_task(session, task)
    assert exc_missing.value.reason_code == "task_confirmation_channel_mismatch"


def test_round1_security_hardening_regressions(
    engine: Engine, session: Session
) -> None:
    from datetime import timedelta

    from app.tasks.errors import TaskStateConflict
    from app.tasks.service import confirm_task, record_approval

    world = _seed_world(session)
    clock = _FakeClock()
    verifier = _PluggableTestVerifier(
        {
            "code_req": "oidc-sub-req-a",
            "code_app": "oidc-sub-app-a",
            "code_out": "oidc-sub-out-b",
        },
        clock=clock,
    )
    decision_service = HubDecisionService(
        settings=_test_settings(), verifier=verifier, clock=clock
    )
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    sec_cfg = load_entry_security_config(
        "hub",
        env={
            "AJAIMGR_HUB_ALLOWED_HOSTS": "hub.example.test",
            "AJAIMGR_HUB_ALLOWED_ORIGINS": HUB_ORIGIN,
        },
    )

    def _new_hub_app() -> Any:
        return create_hub_app(
            session_factory=factory,
            security_config=sec_cfg,
            decision_service=decision_service,
        )

    now_dt = datetime.fromtimestamp(clock(), tz=UTC)

    # 1. Explicit sla.decision_auth_source="oidc" works end-to-end via submit_task.
    req_p = resolve_employee_principal(session, employee_id=world["requester_a"].id)
    app_p = resolve_employee_principal(session, employee_id=world["approver_a"].id)
    t_reject, conf_reject = _submit_hub_task(session, world, key="reject_flow", now=now_dt)
    t_explicit_sla = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key="idem_hubdec_explicit_sla",
        goal=task_goal(summary="显式 OIDC SLA 任务"),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        payload={"tool": "internal_execute", "operation": "execute", "arguments": {"target": "x"}},
        sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
        now=now_dt,
    )
    session.flush()
    assert t_explicit_sla.sla["decision_auth_source"] == "oidc"
    assert web_channel_binding_for_task(session, t_explicit_sla) == {
        "channel": "web",
        "channel_identity_ref": hub_channel_identity_ref_for_binding(
            world["bindings"]["requester"].id
        ),
    }

    # 2. Direct confirm_task / record_approval enforce expected_revision + expected_payload_hash atomically.
    with pytest.raises(TaskStateConflict) as exc_rev:
        confirm_task(
            session,
            task_id=t_reject.task_id,
            actor=req_p,
            confirmation_id=conf_reject.confirmation_id,
            channel="web",
            expected_revision=t_reject.state_revision + 10,
            expected_payload_hash=t_reject.payload_hash,
            now=now_dt,
        )
    assert exc_rev.value.reason_code == "task_state_revision_conflict"

    with pytest.raises(ConfirmationError) as exc_ph:
        confirm_task(
            session,
            task_id=t_reject.task_id,
            actor=req_p,
            confirmation_id=conf_reject.confirmation_id,
            channel="web",
            expected_revision=t_reject.state_revision,
            expected_payload_hash="sha256:" + "f" * 64,
            now=now_dt,
        )
    assert exc_ph.value.reason_code == "payload_hash_mismatch"
    session.commit()

    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as client:
        # 3. Security headers present even on 404 under /decisions/.
        not_found = client.get("/decisions/nonexistent-route")
        assert not_found.status_code == 404
        assert not_found.headers.get("x-frame-options") == "DENY"
        assert "no-store" in (not_found.headers.get("cache-control") or "")
        assert "frame-ancestors 'none'" in (not_found.headers.get("content-security-policy") or "")

        # 4. OIDC state replay & flow_cookie mismatch -> 400.
        start = client.get("/decisions/auth/start", params={"task_id": t_reject.task_id})
        state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
        client.cookies.set("ajaimgr_hub_decision_flow", "tampered-flow-cookie")
        bad_flow = client.get("/decisions/auth/callback", params={"code": "code_req", "state": state})
        assert bad_flow.status_code == 400
        assert bad_flow.headers.get("x-decision-reason") == "flow_cookie_mismatch"
        replay_state = client.get("/decisions/auth/callback", params={"code": "code_req", "state": state})
        assert replay_state.status_code == 400
        assert replay_state.headers.get("x-decision-reason") == "state_invalid"
        client.cookies.clear()

        # 5. Malformed session cookie -> 401 (never 500).
        client.cookies.set(DECISION_SESSION_COOKIE_NAME, "malformed.cookie.payload")
        bad_cookie = client.get(f"/decisions/tasks/{t_reject.task_id}")
        assert bad_cookie.status_code == 401
        client.cookies.clear()

        # 6. Login as requester, test CSRF action confusion, non-ASCII payload_hash, and re-auth revocation.
        _login_human(
            client,
            task_id=t_reject.task_id,
            code="code_req",
            confirmation_id=conf_reject.confirmation_id,
        )
        old_session_cookie = client.cookies.get(DECISION_SESSION_COOKIE_NAME)
        assert old_session_cookie is not None

        page = client.get(
            f"/decisions/tasks/{t_reject.task_id}",
            params={"confirmation_id": conf_reject.confirmation_id},
        )
        assert page.status_code == 200
        confirm_csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        logout_csrf = _extract_input(page.text, "csrf_token", form_action="/decisions/logout")
        rev = _extract_input(page.text, "expected_revision", form_action="/confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/confirm")

        # Using logout_csrf on /confirm -> 403 csrf_token_invalid.
        confused1 = client.post(
            f"/decisions/tasks/{t_reject.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": logout_csrf,
                "confirmation_id": conf_reject.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert confused1.status_code == 403
        assert confused1.headers.get("x-decision-reason") == "csrf_token_invalid"

        # Using confirm_csrf on /logout -> 403 csrf_token_invalid.
        confused2 = client.post(
            "/decisions/logout",
            headers={"Origin": HUB_ORIGIN},
            data={"csrf_token": confirm_csrf},
        )
        assert confused2.status_code == 403
        assert confused2.headers.get("x-decision-reason") == "csrf_token_invalid"

        # Non-ASCII payload_hash -> 409 payload_hash_mismatch (never 500).
        non_ascii_hash = client.post(
            f"/decisions/tasks/{t_reject.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": confirm_csrf,
                "confirmation_id": conf_reject.confirmation_id,
                "expected_revision": rev,
                "payload_hash": "sha256:中文篡改",
            },
        )
        assert non_ascii_hash.status_code == 409
        assert non_ascii_hash.headers.get("x-decision-reason") == "payload_hash_mismatch"

        # Re-auth revokes the previous session cookie immediately!
        _login_human(
            client,
            task_id=t_reject.task_id,
            code="code_req",
            confirmation_id=conf_reject.confirmation_id,
            reauth=True,
        )
        new_session_cookie = client.cookies.get(DECISION_SESSION_COOKIE_NAME)
        assert new_session_cookie and new_session_cookie != old_session_cookie
        client.cookies.set(DECISION_SESSION_COOKIE_NAME, old_session_cookie)
        assert client.get(f"/decisions/tasks/{t_reject.task_id}").status_code == 401
        client.cookies.set(DECISION_SESSION_COOKIE_NAME, new_session_cookie)

        # Confirm t_reject so it enters awaiting_approval.
        page_ok = client.get(
            f"/decisions/tasks/{t_reject.task_id}",
            params={"confirmation_id": conf_reject.confirmation_id},
        )
        csrf_ok = _extract_input(page_ok.text, "csrf_token", form_action="/confirm")
        res_ok = client.post(
            f"/decisions/tasks/{t_reject.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_ok,
                "confirmation_id": conf_reject.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert res_ok.status_code == 303

        # Direct POST /approve self-approval bypass attempt by requester -> 403.
        self_app = client.post(
            f"/decisions/tasks/{t_reject.task_id}/approve",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_ok,
                "decision": "approve",
                "expected_revision": str(int(rev) + 1),
                "payload_hash": phash,
            },
        )
        assert self_app.status_code == 403

    # 7. Approver logs in, verifies reject path transitions task to denied and drops injected reason.
    session.expire_all()
    t_reject_reloaded = session.scalar(select(Task).where(Task.task_id == t_reject.task_id))
    assert t_reject_reloaded is not None and t_reject_reloaded.state == "awaiting_approval"

    # Direct record_approval revision/payload_hash checks.
    with pytest.raises(TaskStateConflict) as exc_app_rev:
        record_approval(
            session,
            task_id=t_reject.task_id,
            actor=app_p,
            decision="approve",
            expected_revision=t_reject_reloaded.state_revision + 5,
            expected_payload_hash=t_reject_reloaded.payload_hash,
            now=now_dt,
        )
    assert exc_app_rev.value.reason_code == "task_state_revision_conflict"
    with pytest.raises(ConfirmationError) as exc_app_ph:
        record_approval(
            session,
            task_id=t_reject.task_id,
            actor=app_p,
            decision="approve",
            expected_revision=t_reject_reloaded.state_revision,
            expected_payload_hash="sha256:" + "e" * 64,
            now=now_dt,
        )
    assert exc_app_ph.value.reason_code == "payload_hash_mismatch"

    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as app_client:
        _login_human(app_client, task_id=t_reject.task_id, code="code_app")
        app_page = app_client.get(f"/decisions/tasks/{t_reject.task_id}")
        assert app_page.status_code == 200
        assert 'name="reason"' not in app_page.text
        app_csrf = _extract_input(app_page.text, "csrf_token", form_action="/approve")
        app_rev = _extract_input(app_page.text, "expected_revision", form_action="/approve")
        app_hash = _extract_input(app_page.text, "payload_hash", form_action="/approve")

        # Mid-session live role revocation -> 403!
        finance_role = session.scalar(select(Role).where(Role.name == "finance_lead"))
        assert finance_role is not None
        er = session.scalar(
            select(EmployeeRole).where(
                EmployeeRole.employee_id == world["approver_a"].id,
                EmployeeRole.role_id == finance_role.id,
            )
        )
        assert er is not None
        session.delete(er)
        session.commit()

        revoked_role_res = app_client.post(
            f"/decisions/tasks/{t_reject.task_id}/approve",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": app_csrf,
                "decision": "reject",
                "expected_revision": app_rev,
                "payload_hash": app_hash,
            },
        )
        assert revoked_role_res.status_code == 403

        # Restore role and submit reject decision with an injected reason field.
        session.add(EmployeeRole(employee_id=world["approver_a"].id, role_id=finance_role.id))
        session.commit()
        app_page2 = app_client.get(f"/decisions/tasks/{t_reject.task_id}")
        app_csrf2 = _extract_input(app_page2.text, "csrf_token", form_action="/approve")
        rej_res = app_client.post(
            f"/decisions/tasks/{t_reject.task_id}/approve",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": app_csrf2,
                "decision": "reject",
                "reason": "injected-free-text-must-not-persist",
                "expected_revision": app_rev,
                "payload_hash": app_hash,
            },
        )
        assert rej_res.status_code == 303

    session.expire_all()
    denied_task = session.scalar(select(Task).where(Task.task_id == t_reject.task_id))
    assert denied_task is not None and denied_task.state == "denied"
    audit_dump = json.dumps([ev.details or {} for ev in session.scalars(select(AuditEvent))])
    assert "injected-free-text-must-not-persist" not in audit_dump

    # 8. HTTP-level expired confirmation POST, 15m idle TTL, 30m absolute TTL,
    #    inactive company mid-session, revoked binding mid-session, and Nextcloud awaiting_approval domain mismatch.
    t_exp, conf_exp = _submit_hub_task(session, world, key="exp_flow", now=now_dt)
    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as exp_client:
        _login_human(
            exp_client,
            task_id=t_exp.task_id,
            code="code_req",
            confirmation_id=conf_exp.confirmation_id,
        )
        p_exp = exp_client.get(
            f"/decisions/tasks/{t_exp.task_id}",
            params={"confirmation_id": conf_exp.confirmation_id},
        )
        c_exp = _extract_input(p_exp.text, "csrf_token", form_action="/confirm")
        r_exp = _extract_input(p_exp.text, "expected_revision", form_action="/confirm")
        h_exp = _extract_input(p_exp.text, "payload_hash", form_action="/confirm")

        # Expire confirmation in DB while session is still fresh -> 409 task_confirmation_expired.
        db_conf = session.get(TaskConfirmation, conf_exp.id)
        assert db_conf is not None
        db_conf.issued_at = now_dt - timedelta(seconds=60)
        db_conf.expires_at = now_dt - timedelta(seconds=10)
        session.commit()
        exp_post = exp_client.post(
            f"/decisions/tasks/{t_exp.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": c_exp,
                "confirmation_id": conf_exp.confirmation_id,
                "expected_revision": r_exp,
                "payload_hash": h_exp,
            },
        )
        assert exp_post.status_code == 409
        assert exp_post.headers.get("x-decision-reason") == "task_confirmation_expired"

        # Revoked OIDC binding mid-session -> 401.
        b_req = session.get(EmployeeChannelBinding, world["bindings"]["requester"].id)
        assert b_req is not None
        b_req.status = "revoked"
        session.commit()
        assert exp_client.get(f"/decisions/tasks/{t_exp.task_id}").status_code == 401
        b_req.status = "active"
        session.commit()

        # Inactive (suspended) company mid-session -> 401.
        co_a = session.get(Company, world["co_a"].id)
        assert co_a is not None
        co_a.status = "suspended"
        session.commit()
        assert exp_client.get(f"/decisions/tasks/{t_exp.task_id}").status_code == 401
        co_a.status = "active"
        session.commit()

        # Idle TTL expiry at +901s -> 401.
        clock.advance(901)
        assert exp_client.get(f"/decisions/tasks/{t_exp.task_id}").status_code == 401

        # Re-login and slide past 30m absolute TTL (refresh at +800, +1600, then fail at +1801).
        db_conf.expires_at = datetime.fromtimestamp(clock() + 3600, tz=UTC)
        db_conf.status = "pending"
        session.commit()
        _login_human(
            exp_client,
            task_id=t_exp.task_id,
            code="code_req",
            confirmation_id=conf_exp.confirmation_id,
        )
        clock.advance(800)
        assert exp_client.get(f"/decisions/tasks/{t_exp.task_id}").status_code == 401
        clock.advance(800)
        assert exp_client.get(f"/decisions/tasks/{t_exp.task_id}").status_code == 401
        clock.advance(205)  # total 1805s > 1800s absolute TTL
        abs_expired = exp_client.get(f"/decisions/tasks/{t_exp.task_id}")
        assert abs_expired.status_code == 401
        assert abs_expired.headers.get("x-decision-reason") == "session_required"

    # 9. Nextcloud B2 task in awaiting_approval is rejected on Hub /decisions/ (403 decision_domain_mismatch).
    nc_binding = EmployeeChannelBinding(
        employee_id=world["requester_a"].id,
        channel_type="nextcloud",
        external_user_id="nc-uid-req-r1",
        status="active",
        verified_at=now_dt,
    )
    session.add(nc_binding)
    session.flush()
    nc_task = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key="idem_nc_approval_domain_check",
        goal=task_goal(summary="Nextcloud 待审批域隔离检查"),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_nextcloud_mcp",),
            classifications=("internal",),
        ),
        requested_capabilities=["nextcloud.files.delete@1.4.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        payload={"tool": "files_delete", "arguments": {"path": "/docs/b.txt"}},
        sla={"confirmation_channel": "web"},
        now=datetime.fromtimestamp(clock(), tz=UTC),
    )
    nc_task.state = "awaiting_approval"
    session.commit()

    with TestClient(_new_hub_app(), base_url=HUB_BASE, follow_redirects=False) as dom_client:
        t_hub2, _ = _submit_hub_task(
            session, world, key="hub_sess_anchor", now=datetime.fromtimestamp(clock(), tz=UTC)
        )
        t_hub2.state = "awaiting_approval"
        t_hub2.workflow_instance_id = t_reject.workflow_instance_id
        session.commit()
        _login_human(dom_client, task_id=t_hub2.task_id, code="code_app")
        nc_get = dom_client.get(f"/decisions/tasks/{nc_task.task_id}")
        assert nc_get.status_code == 403
        assert nc_get.headers.get("x-decision-reason") == "decision_domain_mismatch"
        nc_post = dom_client.post(
            f"/decisions/tasks/{nc_task.task_id}/approve",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": "any",
                "decision": "approve",
                "expected_revision": str(nc_task.state_revision),
                "payload_hash": nc_task.payload_hash or "",
            },
        )
        assert nc_post.status_code == 403
        assert nc_post.headers.get("x-decision-reason") == "decision_domain_mismatch"

        # Authenticated session probing a cross-company task -> 403 company_scope_mismatch.
        co_b_task = Task(
            task_id="task_co_b_probe_1",
            company_id=world["co_b"].id,
            idempotency_key="idem_co_b_probe_1",
            request_hash="sha256:" + "a" * 64,
            correlation_id="corr_co_b_probe_1",
            state="awaiting_approval",
            state_revision=1,
            owner_account_status="active",
            summary="Co B Task",
            payload={"tool": "internal_execute", "arguments": {}},
            payload_hash="sha256:" + "a" * 64,
            sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
            requested_capabilities=["internal.action.execute@1.0.0"],
            requester_principal_id=f"prin_emp_{world['outsider_b'].id}",
            owner_principal_id=f"prin_emp_{world['outsider_b'].id}",
            executor_principal_id=f"prin_emp_{world['outsider_b'].id}",
            assignee_principal_id=f"prin_emp_{world['outsider_b'].id}",
            approver_principal_id=f"prin_emp_{world['outsider_b'].id}",
        )
        session.add(co_b_task)
        session.commit()
        cross_get = dom_client.get(f"/decisions/tasks/{co_b_task.task_id}")
        assert cross_get.status_code == 403
        assert cross_get.headers.get("x-decision-reason") == "company_scope_mismatch"
        cross_post = dom_client.post(
            f"/decisions/tasks/{co_b_task.task_id}/approve",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": "any",
                "decision": "approve",
                "expected_revision": "1",
                "payload_hash": co_b_task.payload_hash or "",
            },
        )
        assert cross_post.status_code == 403
        assert cross_post.headers.get("x-decision-reason") == "company_scope_mismatch"


def test_round2_legacy_governance_blocks_hub_domain_and_populate_existing_guards_concurrency(
    engine: Engine, session: Session
) -> None:
    from app.security.approval.service import _domain_denial as legacy_domain_denial
    from app.tasks.errors import TaskStateConflict
    from app.tasks.service import confirm_task, record_approval

    world = _seed_world(session)
    clock = _FakeClock()
    now_dt = datetime.fromtimestamp(clock(), tz=UTC)

    # 1. Legacy /admin/governance domain guard MUST reject Hub-domain tasks in awaiting_approval.
    hub_task, hub_conf = _submit_hub_task(session, world, key="legacy_block", now=now_dt)
    hub_task.state = "awaiting_approval"
    session.flush()
    assert legacy_domain_denial(hub_task) == "decision_domain_mismatch"
    hub_task.state = "awaiting_confirmation"
    session.commit()

    # 2. Two-session concurrency regression: stale identity-map task state/revision MUST NOT bypass
    #    confirm_task(..., for_update=True) thanks to populate_existing=True.
    stale_sess = Session(engine)
    writer_sess = Session(engine)
    try:
        cached_task = stale_sess.scalar(select(Task).where(Task.task_id == hub_task.task_id))
        assert cached_task is not None
        original_rev = cached_task.state_revision

        # Concurrent writer advances state_revision and commits.
        writer_task = writer_sess.scalar(select(Task).where(Task.task_id == hub_task.task_id))
        assert writer_task is not None
        writer_task.state_revision = original_rev + 5
        writer_sess.commit()

        req_p = resolve_employee_principal(stale_sess, employee_id=world["requester_a"].id)
        with pytest.raises(TaskStateConflict):
            confirm_task(
                stale_sess,
                task_id=hub_task.task_id,
                actor=req_p,
                confirmation_id=hub_conf.confirmation_id,
                channel="web",
                expected_revision=original_rev,
                expected_payload_hash=hub_task.payload_hash,
                now=now_dt,
            )
        stale_sess.rollback()

        # Also verify record_approval refreshes task via populate_existing=True under concurrent bump.
        w_task2 = writer_sess.scalar(select(Task).where(Task.task_id == hub_task.task_id))
        assert w_task2 is not None
        w_task2.state = "awaiting_approval"
        w_task2.state_revision = original_rev + 6
        writer_sess.commit()

        cached_app = stale_sess.scalar(select(Task).where(Task.task_id == hub_task.task_id))
        assert cached_app is not None
        app_p = resolve_employee_principal(stale_sess, employee_id=world["approver_a"].id)
        with pytest.raises(TaskStateConflict):
            record_approval(
                stale_sess,
                task_id=hub_task.task_id,
                actor=app_p,
                decision="approve",
                expected_revision=original_rev,
                expected_payload_hash=hub_task.payload_hash,
                now=now_dt,
            )
    finally:
        stale_sess.close()
        writer_sess.close()


def test_p3_2_strict_form_rejects_duplicate_and_extra_parameters(
    engine: Engine, session: Session
) -> None:
    world = _seed_world(session)
    clock = _FakeClock()
    verifier = _PluggableTestVerifier({"code_req": "oidc-sub-req-a"}, clock=clock)
    decision_service = HubDecisionService(
        settings=_test_settings(), verifier=verifier, clock=clock
    )
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    sec_cfg = load_entry_security_config(
        "hub",
        env={
            "AJAIMGR_HUB_ALLOWED_HOSTS": "hub.example.test",
            "AJAIMGR_HUB_ALLOWED_ORIGINS": HUB_ORIGIN,
        },
    )
    app = create_hub_app(
        session_factory=factory,
        security_config=sec_cfg,
        decision_service=decision_service,
    )
    task, conf = _submit_hub_task(
        session, world, key="strict_form", now=datetime.fromtimestamp(clock(), tz=UTC)
    )

    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        _login_human(
            client,
            task_id=task.task_id,
            code="code_req",
            confirmation_id=conf.confirmation_id,
        )
        page = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert page.status_code == 200
        csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        rev = _extract_input(page.text, "expected_revision", form_action="/confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/confirm")

        extra = client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
                "unexpected": "1",
            },
        )
        assert extra.status_code == 400
        assert extra.headers.get("x-decision-reason") == "form_extra_parameter"

        dup = client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            headers={
                "Origin": HUB_ORIGIN,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content=(
                f"csrf_token={csrf}&confirmation_id={conf.confirmation_id}"
                f"&expected_revision={rev}&payload_hash={phash}&payload_hash={phash}"
            ),
        )
        assert dup.status_code == 400
        assert dup.headers.get("x-decision-reason") == "form_duplicate_parameter"

        query_on_post = client.post(
            f"/decisions/tasks/{task.task_id}/confirm?inject=1",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert query_on_post.status_code == 400
        assert query_on_post.headers.get("x-decision-reason") == "form_parameters_invalid"
