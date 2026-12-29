"""End-to-end Hub ``/decisions/`` integration tests for P3-2 (Issue #194).

Covers:
* Independent human OIDC login redirect for ``/decisions/questions/{qid}``;
* Plan-level & task-level (T11) GET/POST clarification UI & strict form rules
  (duplicate / extra / query param rejection, Origin/Host/CSRF, 5m reauth, TTL);
* Explicit confirmation rejection (``POST /decisions/tasks/{tid}/reject-confirm``)
  with separate per-action one-time CSRF token, T16 denial, and writer release;
* Natural confirmation expiration re-sign under v2.0.0 ``approve_then_confirm``
  for BOTH ``awaiting_confirmation`` and ``queued`` (T74):
  - old confirmation links strictly rejected (never auto-reissued),
  - clean task entry (no old ID) issues fresh link,
  - approval TTL NOT extended, old Grant revoked & lease released on T74,
  - ``HubRequest.status`` updated to ``awaiting_input``,
  - same-revision cross-round confirmation swap blocked under lock,
  - concurrent reissue yields at most one active pending confirmation,
  - legacy v1.x policy and committed call intent block reissue;
* Cross-domain isolation preserving exact B2 ``chan_nc_*`` matching and
  sanitized audit trail (zero raw answers, codes, verifiers, or tokens).
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.governance.models import ExecutionGrant, GovernanceDecisionRecord
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeChannelBinding, EmployeeRole, Role
from app.plans.clarifications import ClarificationError, create_clarification_question
from app.plans.models import BusinessOperation, HubRequest
from app.plans.service import (
    claim_operation_writer,
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.security.approval.identity import channel_identity_ref_for_binding
from app.security.decisions.config import HubDecisionSettings
from app.security.decisions.identity import hub_channel_identity_ref_for_binding
from app.security.decisions.oidc import (
    HumanIdentityVerificationError,
    OidcVerifiedIdentity,
)
from app.security.decisions.service import (
    AUDIT_HUB_CLARIFICATION_ANSWERED,
    AUDIT_HUB_CONFIRMATION_REISSUED,
    AUDIT_HUB_CONFIRMATION_REJECTED,
    HubDecisionService,
)
from app.security.decisions.session import DECISION_SESSION_COOKIE_NAME
from app.tasks import worker
from app.tasks.models import Task, TaskConfirmation, TaskLease
from app.tasks.service import (
    confirm_task,
    record_approval,
    reissue_confirmation,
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
DECISION_SECRET = b"p3-2-hub-decision-secret-material-32bytes!!"
ISSUER = "https://idp.example.test"


class _FakeClock:
    def __init__(self, start: float = 1_760_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def dt(self) -> datetime:
        return datetime.fromtimestamp(self.now, tz=UTC)

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _TestVerifier:
    def __init__(self, mapping: dict[str, str], clock: _FakeClock) -> None:
        self.mapping = dict(mapping)
        self.clock = clock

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
        sub = self.mapping.get(code)
        if sub is None:
            raise HumanIdentityVerificationError("unknown_code")
        return OidcVerifiedIdentity(
            issuer=settings.oidc_issuer,
            subject=sub,
            auth_time=int(self.clock()),
        )


def _settings() -> HubDecisionSettings:
    return HubDecisionSettings(
        oidc_issuer=ISSUER,
        oidc_authorize_url=f"{ISSUER}/authorize",
        oidc_token_url=f"{ISSUER}/token",
        oidc_userinfo_url=None,
        oidc_client_id="hub-p3-2-ci",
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
    chunk = html
    if form_action is not None:
        m_form = re.search(
            rf'<form[^>]*action="[^"]*{re.escape(form_action)}"[^>]*>(.*?)</form>',
            html,
            flags=re.DOTALL,
        )
        assert m_form is not None, f"missing form ending with {form_action!r}"
        chunk = m_form.group(1)
    m = re.search(rf'name="{re.escape(name)}"\s+value="([^"]*)"', chunk)
    assert m is not None, f"missing input {name!r}"
    return m.group(1)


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
            "rule_id": "hub_internal_dual",
            "capability": "internal.action.execute@1.0.0",
            "required_confirmation": True,
            "required_approval": True,
            "ttl_seconds": 3600,
        },
        {
            **common,
            "rule_id": "nc_delete_gate",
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


def _seed(session: Session, *, policy_version: str = "2.0.0") -> dict[str, Any]:
    now = datetime.now(UTC)
    org = make_org(session)
    policy = publish_policy(
        session,
        org,
        version=policy_version,
        rules=_policy_rules(),
        hard_denies=[],
    )
    caps = publish_catalog_capabilities(
        session,
        company_id=org.company.id,
        approver_employee_id=org.admin.id,
        capabilities=("internal.action.execute@1.0.0", "nextcloud.files.delete@1.4.0"),
    )
    service_id = caps["internal.action.execute@1.0.0"].service_id

    co_b = Company(name="P32 Co B", status="active")
    session.add(co_b)
    session.flush()
    outsider_b = Employee(company_id=co_b.id, employee_no="P32-B", status="active")
    session.add(outsider_b)
    session.flush()
    fin_role = session.scalar(select(Role).where(Role.name == "finance_lead"))
    assert fin_role is not None
    session.add(EmployeeRole(employee_id=outsider_b.id, role_id=fin_role.id))

    bindings: dict[str, EmployeeChannelBinding] = {}
    for key, emp, sub in (
        ("req", org.employee, "oidc-p32-req"),
        ("app", org.finance, "oidc-p32-app"),
        ("out", outsider_b, "oidc-p32-out"),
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
    session.commit()

    return {
        "org": org,
        "policy": policy,
        "service_id": service_id,
        "req_emp": org.employee,
        "app_emp": org.finance,
        "out_emp": outsider_b,
        "bindings": bindings,
        "req_ref": hub_channel_identity_ref_for_binding(bindings["req"].id),
    }


def _hub_app(engine: Engine, clock: _FakeClock) -> Any:
    verifier = _TestVerifier(
        {
            "code_req": "oidc-p32-req",
            "code_app": "oidc-p32-app",
            "code_out": "oidc-p32-out",
        },
        clock=clock,
    )
    svc = HubDecisionService(settings=_settings(), verifier=verifier, clock=clock)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    sec_cfg = load_entry_security_config(
        "hub",
        env={
            "AJAIMGR_HUB_ALLOWED_HOSTS": "hub.example.test",
            "AJAIMGR_HUB_ALLOWED_ORIGINS": HUB_ORIGIN,
        },
    )
    return create_hub_app(
        session_factory=factory,
        security_config=sec_cfg,
        decision_service=svc,
    )


def _login(
    client: TestClient,
    *,
    code: str,
    task_id: str | None = None,
    confirmation_id: str | None = None,
    question_id: str | None = None,
    reauth: bool = False,
) -> str:
    params: dict[str, str] = {}
    if task_id:
        params["task_id"] = task_id
    if confirmation_id:
        params["confirmation_id"] = confirmation_id
    if question_id:
        params["question_id"] = question_id
    if reauth:
        params["reauth"] = "1"
    start = client.get("/decisions/auth/start", params=params)
    assert start.status_code == 303, start.text
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    cb = client.get("/decisions/auth/callback", params={"code": code, "state": state})
    assert cb.status_code == 303, (cb.status_code, cb.headers, cb.text)
    assert DECISION_SESSION_COOKIE_NAME in client.cookies
    return cb.headers["location"]


def _submit_v2_approved_task(
    session: Session,
    world: dict[str, Any],
    *,
    key: str,
    now_dt: datetime,
) -> tuple[HubRequest, Task, TaskConfirmation]:
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)
    app_p = resolve_employee_principal(session, employee_id=world["app_emp"].id)
    reg = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=req_p.principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key=f"idem_req_{key}",
        normalized_input={"action": "execute", "target": key},
        now=now_dt,
    )
    req = reg.request
    op_res = register_or_resolve_business_operation(
        session,
        company_id=world["org"].company.id,
        service_id=world["service_id"],
        business_domain="finance",
        action="execute",
        business_content={"target": key},
        natural_id=f"nat-{key}",
        first_request_id=req.id,
        now=now_dt,
    )
    task = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key=f"idem_t_{key}",
        goal=task_goal(summary=f"P3-2 任务 {key}"),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        payload={"tool": "internal_execute", "operation": "execute", "arguments": {"target": key}},
        sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
        now=now_dt,
    )
    claim_operation_writer(
        session,
        company_id=world["org"].company.id,
        operation_id=op_res.operation.id,
        task_id=task.task_id,
        call_role="primary_write",
        request_id=req.id,
        now=now_dt,
    )
    assert task.state == "awaiting_approval"
    task = record_approval(
        session,
        task_id=task.task_id,
        actor=app_p,
        decision="approve",
        ttl_seconds=3600,
        now=now_dt,
    )
    assert task.state == "awaiting_confirmation"
    conf = session.scalar(
        select(TaskConfirmation)
        .where(TaskConfirmation.task_id == task.task_id, TaskConfirmation.status == "pending")
        .order_by(TaskConfirmation.id)
    )
    assert conf is not None
    session.commit()
    return req, task, conf


def test_question_oidc_redirect_strict_forms_plan_bump_and_task_t11(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)
    app_p = resolve_employee_principal(session, employee_id=world["app_emp"].id)

    req_plan = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=req_p.principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key="idem_ui_plan_1",
        normalized_input={"action": "archive", "invoice": "inv_1"},
        now=now_dt,
    ).request
    orig_hash = req_plan.input_hash
    # Non-requester creation must be rejected under tightened creation contract.
    with pytest.raises(ClarificationError) as exc_plan_creator:
        create_clarification_question(
            session,
            actor=app_p,
            request_id=req_plan.request_id,
            scope="plan",
            step_id="archive",
            prompt="请选择归档目标目录",
            field_schema={
                "directory_ref": {
                    "label": "目标目录",
                    "type": "enum",
                    "required": True,
                    "allowed_values": ["dir_2026_12", "dir_2027_01"],
                },
                "memo": {
                    "label": "备注",
                    "type": "string",
                    "required": True,
                    "max_length": 40,
                },
            },
            ttl_seconds=600,
            channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
            now=now_dt,
        )
    assert exc_plan_creator.value.reason_code == "clarification_actor_invalid"

    q_plan = create_clarification_question(
        session,
        actor=req_p,
        request_id=req_plan.request_id,
        scope="plan",
        step_id="archive",
        prompt="请选择归档目标目录",
        field_schema={
            "directory_ref": {
                "label": "目标目录",
                "type": "enum",
                "required": True,
                "allowed_values": ["dir_2026_12", "dir_2027_01"],
            },
            "memo": {
                "label": "备注",
                "type": "string",
                "required": True,
                "max_length": 40,
            },
        },
        ttl_seconds=600,
        channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
        now=now_dt,
    )
    session.commit()

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        # Unauthenticated GET hides prompt/fields and points to question auth/start.
        bare = client.get(f"/decisions/questions/{q_plan.question_id}")
        assert bare.status_code == 401
        assert "请选择归档目标目录" not in bare.text
        assert f"question_id={q_plan.question_id}" in bare.text

        # auth/start rejects both task_id & question_id, or question_id + confirmation_id.
        assert client.get(
            "/decisions/auth/start",
            params={"task_id": "task_12345", "question_id": q_plan.question_id},
        ).status_code == 400
        assert client.get(
            "/decisions/auth/start",
            params={"question_id": q_plan.question_id, "confirmation_id": "conf_12345"},
        ).status_code == 400

        # Outsider cross-company rejected at OIDC callback.
        start_out = client.get("/decisions/auth/start", params={"question_id": q_plan.question_id})
        state_out = parse_qs(urlsplit(start_out.headers["location"]).query)["state"][0]
        cb_out = client.get("/decisions/auth/callback", params={"code": "code_out", "state": state_out})
        assert cb_out.status_code == 403
        assert cb_out.headers.get("x-decision-reason") == "company_scope_mismatch"

        # Valid requester OIDC login redirects directly to question page.
        loc = _login(client, code="code_req", question_id=q_plan.question_id)
        assert loc == f"/decisions/questions/{q_plan.question_id}"

        page = client.get(loc)
        assert page.status_code == 200
        assert "请选择归档目标目录" in page.text
        csrf = _extract_input(page.text, "csrf_token", form_action="/answer")
        exp_rev = _extract_input(page.text, "expected_revision", form_action="/answer")

        # Extra form param rejected 400.
        extra_res = client.post(
            f"/decisions/questions/{q_plan.question_id}/answer",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "expected_revision": exp_rev,
                "expected_task_revision": "",
                "expected_task_payload_hash": "",
                "answer.directory_ref": "dir_2026_12",
                "answer.memo": "sensitive-memo-secret-99",
                "role": "admin",
            },
        )
        assert extra_res.status_code == 400
        assert extra_res.headers.get("x-decision-reason") == "form_extra_parameter"

        # Duplicate form param rejected 400.
        dup_res = client.post(
            f"/decisions/questions/{q_plan.question_id}/answer",
            headers={
                "Origin": HUB_ORIGIN,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content=(
                f"csrf_token={csrf}&expected_revision={exp_rev}"
                "&expected_task_revision=&expected_task_payload_hash="
                "&answer.directory_ref=dir_2026_12&answer.directory_ref=dir_2027_01"
                "&answer.memo=ok"
            ),
        )
        assert dup_res.status_code == 400
        assert dup_res.headers.get("x-decision-reason") == "form_duplicate_parameter"

        # Valid answer POST bumps revision, preserves input_hash, zero DAG activation.
        ok = client.post(
            f"/decisions/questions/{q_plan.question_id}/answer",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "expected_revision": exp_rev,
                "expected_task_revision": "",
                "expected_task_payload_hash": "",
                "answer.directory_ref": "dir_2026_12",
                "answer.memo": "sensitive-memo-secret-99",
            },
        )
        assert ok.status_code == 303, (ok.status_code, ok.headers, ok.text)

        # Replay of CSRF rejected.
        replay = client.post(
            f"/decisions/questions/{q_plan.question_id}/answer",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "expected_revision": exp_rev,
                "expected_task_revision": "",
                "expected_task_payload_hash": "",
                "answer.directory_ref": "dir_2026_12",
                "answer.memo": "sensitive-memo-secret-99",
            },
        )
        assert replay.status_code == 403
        assert replay.headers.get("x-decision-reason") == "csrf_token_invalid"

    session.expire_all()
    req_after = session.get(HubRequest, req_plan.id)
    assert req_after is not None
    assert req_after.input_hash == orig_hash
    assert req_after.input_revision == 2
    assert req_after.plan_revision == 2
    assert req_after.status == "accepted"

    # Task-level T11 question via HTTP UI.
    req_t = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=req_p.principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key="idem_ui_task_1",
        normalized_input={"action": "execute", "target": "t11"},
        now=now_dt,
    ).request
    op_res = register_or_resolve_business_operation(
        session,
        company_id=world["org"].company.id,
        service_id=world["service_id"],
        business_domain="finance",
        action="execute",
        business_content={"target": "t11"},
        natural_id="nat-ui-t11",
        first_request_id=req_t.id,
        now=now_dt,
    )
    task = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key="idem_ui_t11",
        goal=task_goal(summary="UI T11 任务", required_inputs=["cost_center"]),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        provided_inputs=["cost_center"],
        payload={"tool": "internal_execute", "arguments": {"target": "t11"}},
        sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
        now=now_dt,
    )
    task.state = "awaiting_clarification"
    task.decision_type = "needs_clarification"
    task.workflow_instance_id = None
    task.result = {**dict(task.result or {}), "inputs_satisfied": False, "missing_inputs": ["cost_center"]}
    rec = session.scalar(select(GovernanceDecisionRecord).where(GovernanceDecisionRecord.decision_id == task.decision_id))
    assert rec is not None
    rec.decision_type = "needs_clarification"
    claim_operation_writer(
        session,
        company_id=world["org"].company.id,
        operation_id=op_res.operation.id,
        task_id=task.task_id,
        call_role="primary_write",
        request_id=req_t.id,
        now=now_dt,
    )
    assert task.goal["required_inputs"] == ["cost_center"]
    # Non-requester task-level creation must be rejected.
    with pytest.raises(ClarificationError) as exc_task_creator:
        create_clarification_question(
            session,
            actor=app_p,
            request_id=req_t.request_id,
            scope="task",
            task_id=task.task_id,
            prompt="请补充成本中心",
            field_schema={"cost_center": {"label": "成本中心", "type": "string", "required": True}},
            channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
            now=now_dt,
        )
    assert exc_task_creator.value.reason_code == "clarification_actor_invalid"

    q_task = create_clarification_question(
        session,
        actor=req_p,
        request_id=req_t.request_id,
        scope="task",
        task_id=task.task_id,
        prompt="请补充成本中心",
        field_schema={"cost_center": {"label": "成本中心", "type": "string", "required": True}},
        channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
        now=now_dt,
    )
    session.commit()

    with TestClient(_hub_app(engine, clock), base_url=HUB_BASE, follow_redirects=False) as c2:
        _login(c2, code="code_req", question_id=q_task.question_id)
        p = c2.get(f"/decisions/questions/{q_task.question_id}")
        assert p.status_code == 200
        csrf_t = _extract_input(p.text, "csrf_token", form_action="/answer")
        rev_t = _extract_input(p.text, "expected_revision", form_action="/answer")
        trev = _extract_input(p.text, "expected_task_revision", form_action="/answer")
        thash = _extract_input(p.text, "expected_task_payload_hash", form_action="/answer")

        res_t = c2.post(
            f"/decisions/questions/{q_task.question_id}/answer",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_t,
                "expected_revision": rev_t,
                "expected_task_revision": trev,
                "expected_task_payload_hash": thash,
                "answer.cost_center": "CC-UI-SECRET-77",
            },
        )
        assert res_t.status_code == 303, (res_t.status_code, res_t.headers, res_t.text)

    session.expire_all()
    task_after = session.scalar(select(Task).where(Task.task_id == task.task_id))
    assert task_after is not None
    assert task_after.state == "awaiting_approval"
    assert task_after.payload["cost_center"] == "CC-UI-SECRET-77"
    assert task_after.payload["tool"] == "internal_execute"

    audits = list(session.scalars(select(AuditEvent)))
    assert any(a.action == AUDIT_HUB_CLARIFICATION_ANSWERED for a in audits)
    dump = json.dumps([a.details or {} for a in audits])
    assert "sensitive-memo-secret-99" not in dump
    assert "CC-UI-SECRET-77" not in dump


def test_explicit_reject_confirmation_and_separate_csrf(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    req, task, conf = _submit_v2_approved_task(session, world, key="rej1", now_dt=clock.dt())

    with TestClient(_hub_app(engine, clock), base_url=HUB_BASE, follow_redirects=False) as client:
        _login(client, code="code_req", task_id=task.task_id, confirmation_id=conf.confirmation_id)
        page = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert page.status_code == 200
        confirm_csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        reject_csrf = _extract_input(page.text, "csrf_token", form_action="/reject-confirm")
        assert confirm_csrf != reject_csrf
        rev = _extract_input(page.text, "expected_revision", form_action="/reject-confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/reject-confirm")

        # Cross-action CSRF confusion: confirm CSRF rejected on /reject-confirm!
        confused = client.post(
            f"/decisions/tasks/{task.task_id}/reject-confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": confirm_csrf,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert confused.status_code == 403
        assert confused.headers.get("x-decision-reason") == "csrf_token_invalid"

        # Re-open page and submit explicit rejection with reject_csrf.
        page2 = client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        reject_csrf2 = _extract_input(page2.text, "csrf_token", form_action="/reject-confirm")
        ok = client.post(
            f"/decisions/tasks/{task.task_id}/reject-confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": reject_csrf2,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert ok.status_code == 303, (ok.status_code, ok.headers, ok.text)

    session.expire_all()
    reloaded_task = session.scalar(select(Task).where(Task.task_id == task.task_id))
    reloaded_req = session.get(HubRequest, req.id)
    reloaded_op = session.scalar(select(BusinessOperation).where(BusinessOperation.first_request_id == req.id))
    assert reloaded_task is not None and reloaded_task.state == "denied"
    assert reloaded_req is not None and reloaded_req.status == "failed"
    assert reloaded_op is not None and reloaded_op.active_writer_task_id is None
    assert any(
        ev.action == AUDIT_HUB_CONFIRMATION_REJECTED
        for ev in session.scalars(select(AuditEvent))
    )


def test_reissue_awaiting_and_queued_t74_old_links_and_same_revision_swap(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()

    # --- Case A: awaiting_confirmation naturally expired ---
    req_a, task_a, conf_a = _submit_v2_approved_task(session, world, key="reissue_a", now_dt=now_dt)
    orig_appr_exp = task_a.approval_ref["expires_at"]
    # Expire confirmation naturally while approval remains valid.
    conf_a.issued_at = now_dt - timedelta(seconds=120)
    conf_a.expires_at = now_dt - timedelta(seconds=10)
    session.commit()

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        # Old link with confirmation_id MUST be rejected on OIDC callback (no auto-reissue).
        start_old = client.get(
            "/decisions/auth/start",
            params={"task_id": task_a.task_id, "confirmation_id": conf_a.confirmation_id},
        )
        state_old = parse_qs(urlsplit(start_old.headers["location"]).query)["state"][0]
        cb_old = client.get("/decisions/auth/callback", params={"code": "code_req", "state": state_old})
        assert cb_old.status_code == 403
        assert cb_old.headers.get("x-decision-reason") == "task_confirmation_expired"

        # Clean task entry (NO confirmation_id) allows login and renders reissue form.
        loc = _login(client, code="code_req", task_id=task_a.task_id)
        assert loc == f"/decisions/tasks/{task_a.task_id}"
        assert "confirmation_id=" not in loc

        # Old link GET even with active session MUST return 409 without reissue form.
        old_get = client.get(
            f"/decisions/tasks/{task_a.task_id}",
            params={"confirmation_id": conf_a.confirmation_id},
        )
        assert old_get.status_code == 409
        assert old_get.headers.get("x-decision-reason") == "task_confirmation_expired"
        assert "/reissue" not in old_get.text

        # Clean entry renders reissue form without old confirmation_id input.
        page = client.get(f"/decisions/tasks/{task_a.task_id}")
        assert page.status_code == 200
        assert 'action="/decisions/tasks/' in page.text and "/reissue" in page.text
        assert 'name="confirmation_id"' not in page.text
        csrf_re = _extract_input(page.text, "csrf_token", form_action="/reissue")
        rev_re = _extract_input(page.text, "expected_revision", form_action="/reissue")
        hash_re = _extract_input(page.text, "payload_hash", form_action="/reissue")

        # Supplying confirmation_id on /reissue rejected 400.
        bad_extra = client.post(
            f"/decisions/tasks/{task_a.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_re,
                "confirmation_id": conf_a.confirmation_id,
                "expected_revision": rev_re,
                "payload_hash": hash_re,
            },
        )
        assert bad_extra.status_code == 400
        assert bad_extra.headers.get("x-decision-reason") == "form_extra_parameter"

        # Valid reissue redirects 303 to NEW confirmation_id and preserves approval TTL.
        ok_re = client.post(
            f"/decisions/tasks/{task_a.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_re,
                "expected_revision": rev_re,
                "payload_hash": hash_re,
            },
        )
        assert ok_re.status_code == 303, (ok_re.status_code, ok_re.headers, ok_re.text)
        new_loc = ok_re.headers["location"]
        new_cid = parse_qs(urlsplit(new_loc).query)["confirmation_id"][0]
        assert new_cid != conf_a.confirmation_id

        # Same-revision cross-round swap protection: expire new_cid, open page,
        # then simulate another round issuing a third confirmation at the SAME
        # state_revision before submitting the stale reissue POST.
        session.expire_all()
        t_a_check = session.scalar(select(Task).where(Task.task_id == task_a.task_id))
        assert t_a_check is not None
        assert t_a_check.approval_ref["expires_at"] == orig_appr_exp
        c_new = session.scalar(select(TaskConfirmation).where(TaskConfirmation.confirmation_id == new_cid))
        assert c_new is not None
        c_new.issued_at = now_dt - timedelta(seconds=120)
        c_new.expires_at = now_dt - timedelta(seconds=5)
        session.commit()

        page_swap = client.get(f"/decisions/tasks/{task_a.task_id}")
        assert page_swap.status_code == 200
        csrf_swap = _extract_input(page_swap.text, "csrf_token", form_action="/reissue")

        # Concurrent round mints a brand-new confirmation while state_revision stays identical.
        req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)
        other_round_conf = reissue_confirmation(
            session,
            task_id=task_a.task_id,
            actor=req_p,
            channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
            now=now_dt + timedelta(seconds=1),
        )
        session.commit()
        assert other_round_conf.confirmation_id != new_cid

        stale_re = client.post(
            f"/decisions/tasks/{task_a.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_swap,
                "expected_revision": rev_re,
                "payload_hash": hash_re,
            },
        )
        assert stale_re.status_code == 409
        assert stale_re.headers.get("x-decision-reason") in {
            "replay_detected",
            "confirmation_round_changed",
        }

    # --- Case B: queued naturally expired -> T74 revokes Grant & releases lease ---
    req_b, task_b, conf_b = _submit_v2_approved_task(session, world, key="reissue_b", now_dt=now_dt)
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)
    task_b = confirm_task(
        session,
        task_id=task_b.task_id,
        actor=req_p,
        confirmation_id=conf_b.confirmation_id,
        channel="web",
        now=now_dt + timedelta(seconds=5),
    )
    assert task_b.state == "queued"
    old_grant_id = task_b.grant_id
    assert old_grant_id is not None
    # Claim a queued lease so T74 must release it.
    claim_res = worker.claim_task(
        session, worker_id="hub-worker-p32", actor=req_p, now=now_dt + timedelta(seconds=10)
    )
    assert claim_res is not None
    # Expire the satisfied confirmation naturally while queued.
    db_conf_b = session.get(TaskConfirmation, conf_b.id)
    assert db_conf_b is not None
    db_conf_b.expires_at = now_dt + timedelta(seconds=20)
    session.commit()
    clock.advance(60)  # now_dt + 60 > expires_at (+20)

    with TestClient(_hub_app(engine, clock), base_url=HUB_BASE, follow_redirects=False) as client_b:
        # Old link to queued task rejected at OIDC callback.
        start_old_b = client_b.get(
            "/decisions/auth/start",
            params={"task_id": task_b.task_id, "confirmation_id": conf_b.confirmation_id},
        )
        state_old_b = parse_qs(urlsplit(start_old_b.headers["location"]).query)["state"][0]
        cb_old_b = client_b.get("/decisions/auth/callback", params={"code": "code_req", "state": state_old_b})
        assert cb_old_b.status_code == 403
        assert cb_old_b.headers.get("x-decision-reason") == "task_confirmation_expired"

        # Clean entry allows reissue via T74.
        loc_b = _login(client_b, code="code_req", task_id=task_b.task_id)
        assert loc_b == f"/decisions/tasks/{task_b.task_id}"
        old_get_b = client_b.get(
            f"/decisions/tasks/{task_b.task_id}",
            params={"confirmation_id": conf_b.confirmation_id},
        )
        assert old_get_b.status_code == 409
        assert "/reissue" not in old_get_b.text

        page_b = client_b.get(f"/decisions/tasks/{task_b.task_id}")
        assert page_b.status_code == 200
        csrf_b = _extract_input(page_b.text, "csrf_token", form_action="/reissue")
        rev_b = _extract_input(page_b.text, "expected_revision", form_action="/reissue")
        hash_b = _extract_input(page_b.text, "payload_hash", form_action="/reissue")

        ok_b = client_b.post(
            f"/decisions/tasks/{task_b.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_b,
                "expected_revision": rev_b,
                "payload_hash": hash_b,
            },
        )
        assert ok_b.status_code == 303, (ok_b.status_code, ok_b.headers, ok_b.text)
        new_cid_b = parse_qs(urlsplit(ok_b.headers["location"]).query)["confirmation_id"][0]
        assert new_cid_b != conf_b.confirmation_id

    session.expire_all()
    t_b_after = session.scalar(select(Task).where(Task.task_id == task_b.task_id))
    assert t_b_after is not None
    assert t_b_after.state == "awaiting_confirmation"
    assert t_b_after.grant_status == "revoked"
    old_grant = session.scalar(
        select(ExecutionGrant).where(ExecutionGrant.grant_id == old_grant_id)
    )
    assert old_grant is not None and old_grant.status == "revoked"
    active_lease = session.scalar(
        select(TaskLease).where(
            TaskLease.task_id == task_b.task_id, TaskLease.released_at.is_(None)
        )
    )
    assert active_lease is None
    req_b_after = session.get(HubRequest, req_b.id)
    assert req_b_after is not None and req_b_after.status == "awaiting_input"
    assert any(
        ev.action == AUDIT_HUB_CONFIRMATION_REISSUED
        for ev in session.scalars(select(AuditEvent))
    )

    # Confirming B2 Nextcloud task keeps exact chan_nc_<id> match and is refused on Hub.
    nc_binding = EmployeeChannelBinding(
        employee_id=world["req_emp"].id,
        channel_type="nextcloud",
        external_user_id="nc-p32-uid",
        status="active",
        verified_at=now_dt,
    )
    session.add(nc_binding)
    session.flush()
    app_p = resolve_employee_principal(session, employee_id=world["app_emp"].id)
    nc_task = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key="idem_p32_b2_nc",
        goal=task_goal(summary="B2 NC 回归"),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_nextcloud_mcp",),
            classifications=("internal",),
        ),
        requested_capabilities=["nextcloud.files.delete@1.4.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        payload={"tool": "files_delete", "arguments": {"path": "/a.txt"}},
        sla={"confirmation_channel": "web"},
        now=clock.dt(),
    )
    assert web_channel_binding_for_task(session, nc_task) == {
        "channel": "web",
        "channel_identity_ref": channel_identity_ref_for_binding(nc_binding.id),
    }
    session.commit()


def test_concurrent_reissue_creates_at_most_one_pending_confirmation(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    _req, task, conf = _submit_v2_approved_task(session, world, key="race_re", now_dt=now_dt)
    conf.issued_at = now_dt - timedelta(seconds=120)
    conf.expires_at = now_dt - timedelta(seconds=5)
    session.commit()

    barrier = threading.Barrier(2)
    ids: list[str] = []
    lock = threading.Lock()

    def run_reissue() -> None:
        with Session(engine) as s:
            actor = resolve_employee_principal(s, employee_id=world["req_emp"].id)
            barrier.wait(timeout=5)
            row = reissue_confirmation(
                s,
                task_id=task.task_id,
                actor=actor,
                channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
                now=now_dt + timedelta(seconds=2),
            )
            s.commit()
            with lock:
                ids.append(row.confirmation_id)

    t1 = threading.Thread(target=run_reissue)
    t2 = threading.Thread(target=run_reissue)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert len(ids) == 2
    assert ids[0] == ids[1]
    session.expire_all()
    pending_rows = list(
        session.scalars(
            select(TaskConfirmation).where(
                TaskConfirmation.task_id == task.task_id,
                TaskConfirmation.status == "pending",
            )
        )
    )
    assert len(pending_rows) == 1


def test_concurrent_web_post_reissue_allows_one_303_and_rejects_conflict_and_replay(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    req, task, conf = _submit_v2_approved_task(
        session, world, key="web_race_re", now_dt=now_dt
    )
    conf.issued_at = now_dt - timedelta(seconds=120)
    conf.expires_at = now_dt - timedelta(seconds=5)
    session.commit()

    app = _hub_app(engine, clock)
    with (
        TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client_1,
        closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as client_2,
    ):
        loc_1 = _login(client_1, code="code_req", task_id=task.task_id)
        loc_2 = _login(client_2, code="code_req", task_id=task.task_id)
        assert loc_1 == f"/decisions/tasks/{task.task_id}"
        assert loc_2 == f"/decisions/tasks/{task.task_id}"
        assert (
            client_1.cookies.get(DECISION_SESSION_COOKIE_NAME)
            != client_2.cookies.get(DECISION_SESSION_COOKIE_NAME)
        )

        page_1 = client_1.get(loc_1)
        page_2 = client_2.get(loc_2)
        assert page_1.status_code == 200
        assert page_2.status_code == 200

        csrf_1 = _extract_input(page_1.text, "csrf_token", form_action="/reissue")
        rev_1 = _extract_input(page_1.text, "expected_revision", form_action="/reissue")
        hash_1 = _extract_input(page_1.text, "payload_hash", form_action="/reissue")
        csrf_2 = _extract_input(page_2.text, "csrf_token", form_action="/reissue")
        rev_2 = _extract_input(page_2.text, "expected_revision", form_action="/reissue")
        hash_2 = _extract_input(page_2.text, "payload_hash", form_action="/reissue")
        assert csrf_1 != csrf_2
        assert rev_1 == rev_2
        assert hash_1 == hash_2

        barrier = threading.Barrier(2)
        results: list[tuple[str, int, str | None, str | None, str]] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def _post_reissue(
            label: str, client: TestClient, csrf: str, rev: str, phash: str
        ) -> None:
            try:
                barrier.wait(timeout=5)
                resp = client.post(
                    f"/decisions/tasks/{task.task_id}/reissue",
                    headers={"Origin": HUB_ORIGIN},
                    data={
                        "csrf_token": csrf,
                        "expected_revision": rev,
                        "payload_hash": phash,
                    },
                )
                with lock:
                    results.append(
                        (
                            label,
                            resp.status_code,
                            resp.headers.get("location"),
                            resp.headers.get("x-decision-reason"),
                            csrf,
                        )
                    )
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors.append(exc)

        t1 = threading.Thread(
            target=_post_reissue, args=("c1", client_1, csrf_1, rev_1, hash_1)
        )
        t2 = threading.Thread(
            target=_post_reissue, args=("c2", client_2, csrf_2, rev_2, hash_2)
        )
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        assert not t1.is_alive() and not t2.is_alive()
        assert not errors, f"concurrent POST /reissue raised: {errors!r}"
        assert len(results) == 2

        winners = [r for r in results if r[1] == 303]
        conflicts = [r for r in results if r[1] == 409]
        assert len(winners) == 1, results
        assert len(conflicts) == 1, results

        winner_label, _ws, winner_loc, _wr, winner_csrf = winners[0]
        loser_label, _ls, _ll, loser_reason, loser_csrf = conflicts[0]
        assert winner_loc is not None
        new_cid = parse_qs(urlsplit(winner_loc).query)["confirmation_id"][0]
        assert new_cid != conf.confirmation_id
        assert loser_reason in {
            "confirmation_round_changed",
            "revision_mismatch",
            "replay_detected",
        }

        winner_client = client_1 if winner_label == "c1" else client_2
        loser_client = client_1 if loser_label == "c1" else client_2

        # Old confirmation link is rejected on both GET (active session) and OIDC callback.
        old_get = winner_client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert old_get.status_code == 409
        assert old_get.headers.get("x-decision-reason") == "task_confirmation_expired"
        assert "/reissue" not in old_get.text

        with closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as old_client:
            start_old = old_client.get(
                "/decisions/auth/start",
                params={"task_id": task.task_id, "confirmation_id": conf.confirmation_id},
            )
            assert start_old.status_code == 303
            state_old = parse_qs(urlsplit(start_old.headers["location"]).query)["state"][0]
            cb_old = old_client.get(
                "/decisions/auth/callback", params={"code": "code_req", "state": state_old}
            )
            assert cb_old.status_code == 403
            assert cb_old.headers.get("x-decision-reason") == "task_confirmation_expired"

        # Replaying either the winning or losing reissue POST is rejected (one-time CSRF).
        replay_win = winner_client.post(
            f"/decisions/tasks/{task.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": winner_csrf,
                "expected_revision": rev_1,
                "payload_hash": hash_1,
            },
        )
        assert replay_win.status_code == 403
        assert replay_win.headers.get("x-decision-reason") == "csrf_token_invalid"

        replay_lose = loser_client.post(
            f"/decisions/tasks/{task.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": loser_csrf,
                "expected_revision": rev_1,
                "payload_hash": hash_1,
            },
        )
        assert replay_lose.status_code == 403
        assert replay_lose.headers.get("x-decision-reason") == "csrf_token_invalid"

    session.expire_all()
    all_confs = list(
        session.scalars(
            select(TaskConfirmation)
            .where(TaskConfirmation.task_id == task.task_id)
            .order_by(TaskConfirmation.id.asc())
        )
    )
    assert len(all_confs) == 2
    pending_rows = [row for row in all_confs if row.status == "pending"]
    expired_rows = [row for row in all_confs if row.status == "expired"]
    assert len(pending_rows) == 1
    assert pending_rows[0].confirmation_id == new_cid
    assert len(expired_rows) == 1
    assert expired_rows[0].confirmation_id == conf.confirmation_id
    reissue_audits = [
        ev
        for ev in session.scalars(select(AuditEvent))
        if ev.action == AUDIT_HUB_CONFIRMATION_REISSUED and ev.resource_id == task.task_id
    ]
    assert len(reissue_audits) == 1
    req_after = session.get(HubRequest, req.id)
    assert req_after is not None and req_after.status == "awaiting_input"


def test_get_rejects_duplicate_and_empty_confirmation_id_params(
    engine: Engine, session: Session
) -> None:
    world = _seed(session)
    clock = _FakeClock()
    _req, task, conf = _submit_v2_approved_task(
        session, world, key="q_param_1", now_dt=clock.dt()
    )

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        # /decisions/auth/start rejects duplicate, empty, and whitespace confirmation_id.
        dup_start = client.get(
            f"/decisions/auth/start?task_id={task.task_id}"
            f"&confirmation_id={conf.confirmation_id}&confirmation_id=conf_other"
        )
        assert dup_start.status_code == 400
        assert dup_start.headers.get("x-decision-reason") == "duplicate_query_parameter"

        dup_same_start = client.get(
            f"/decisions/auth/start?task_id={task.task_id}"
            f"&confirmation_id={conf.confirmation_id}&confirmation_id={conf.confirmation_id}"
        )
        assert dup_same_start.status_code == 400
        assert dup_same_start.headers.get("x-decision-reason") == "duplicate_query_parameter"

        empty_start = client.get(
            f"/decisions/auth/start?task_id={task.task_id}&confirmation_id="
        )
        assert empty_start.status_code == 400
        assert empty_start.headers.get("x-decision-reason") == "invalid_query_parameter"

        blank_start = client.get(
            f"/decisions/auth/start?task_id={task.task_id}&confirmation_id=%20%20"
        )
        assert blank_start.status_code == 400
        assert blank_start.headers.get("x-decision-reason") == "invalid_query_parameter"

        # /decisions/tasks/{task_id} rejects duplicate, empty, and whitespace confirmation_id
        # both before and after login.
        for path, expected_reason in (
            (
                f"/decisions/tasks/{task.task_id}"
                f"?confirmation_id={conf.confirmation_id}&confirmation_id=conf_other",
                "duplicate_query_parameter",
            ),
            (
                f"/decisions/tasks/{task.task_id}?confirmation_id=",
                "invalid_query_parameter",
            ),
            (
                f"/decisions/tasks/{task.task_id}?confirmation_id=%20",
                "invalid_query_parameter",
            ),
        ):
            unauth_resp = client.get(path)
            assert unauth_resp.status_code == 400
            assert unauth_resp.headers.get("x-decision-reason") == expected_reason

        _login(client, code="code_req", task_id=task.task_id, confirmation_id=conf.confirmation_id)
        for path, expected_reason in (
            (
                f"/decisions/tasks/{task.task_id}"
                f"?confirmation_id={conf.confirmation_id}&confirmation_id=conf_other",
                "duplicate_query_parameter",
            ),
            (
                f"/decisions/tasks/{task.task_id}?confirmation_id=",
                "invalid_query_parameter",
            ),
            (
                f"/decisions/tasks/{task.task_id}?confirmation_id=%20",
                "invalid_query_parameter",
            ),
        ):
            auth_resp = client.get(path)
            assert auth_resp.status_code == 400
            assert auth_resp.headers.get("x-decision-reason") == expected_reason


def test_cross_user_reissue_rejected(engine: Engine, session: Session) -> None:
    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    _req, task, conf = _submit_v2_approved_task(
        session, world, key="cross_re", now_dt=now_dt
    )
    conf.issued_at = now_dt - timedelta(seconds=120)
    conf.expires_at = now_dt - timedelta(seconds=10)

    # Auxiliary awaiting_approval task so the same-company approver can hold a real session.
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)
    app_p = resolve_employee_principal(session, employee_id=world["app_emp"].id)
    task_for_app = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key="idem_t_app_sess_aux",
        goal=task_goal(summary="P3-2 审批会话辅助任务"),
        resource_scope=gov_scope(
            "connector",
            resource_ids=(),
            connector_ids=("conn_internal_ops",),
            classifications=("internal",),
        ),
        requested_capabilities=["internal.action.execute@1.0.0"],
        policy_set_id=world["policy"].policy_set_id,
        execution_mode="governed_resource_access",
        payload={"tool": "internal_execute", "operation": "execute", "arguments": {"target": "aux"}},
        sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
        now=now_dt,
    )
    assert task_for_app.state == "awaiting_approval"
    session.commit()

    app = _hub_app(engine, clock)
    with (
        TestClient(app, base_url=HUB_BASE, follow_redirects=False) as out_client,
        closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as app_client,
        closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as req_client,
    ):
        # Cross-company outsider rejected on clean task entry and old link callback.
        start_out = out_client.get("/decisions/auth/start", params={"task_id": task.task_id})
        state_out = parse_qs(urlsplit(start_out.headers["location"]).query)["state"][0]
        cb_out = out_client.get(
            "/decisions/auth/callback", params={"code": "code_out", "state": state_out}
        )
        assert cb_out.status_code == 403
        assert cb_out.headers.get("x-decision-reason") == "company_scope_mismatch"

        start_out_old = out_client.get(
            "/decisions/auth/start",
            params={"task_id": task.task_id, "confirmation_id": conf.confirmation_id},
        )
        state_out_old = parse_qs(urlsplit(start_out_old.headers["location"]).query)["state"][0]
        cb_out_old = out_client.get(
            "/decisions/auth/callback", params={"code": "code_out", "state": state_out_old}
        )
        assert cb_out_old.status_code == 403
        assert cb_out_old.headers.get("x-decision-reason") == "company_scope_mismatch"

        # Same-company non-requester (approver) rejected at OIDC callback for reissue entry.
        start_app = app_client.get("/decisions/auth/start", params={"task_id": task.task_id})
        state_app = parse_qs(urlsplit(start_app.headers["location"]).query)["state"][0]
        cb_app = app_client.get(
            "/decisions/auth/callback", params={"code": "code_app", "state": state_app}
        )
        assert cb_app.status_code == 403
        assert cb_app.headers.get("x-decision-reason") == "task_confirmation_actor_invalid"

        # Same-company non-requester holding a valid session cannot view or POST /reissue
        # even with the requester's live CSRF token.
        _login(app_client, code="code_app", task_id=task_for_app.task_id)
        app_get = app_client.get(f"/decisions/tasks/{task.task_id}")
        assert app_get.status_code == 403
        assert app_get.headers.get("x-decision-reason") == "task_confirmation_actor_invalid"
        assert "/reissue" not in app_get.text

        _login(req_client, code="code_req", task_id=task.task_id)
        req_page = req_client.get(f"/decisions/tasks/{task.task_id}")
        assert req_page.status_code == 200
        csrf_re = _extract_input(req_page.text, "csrf_token", form_action="/reissue")
        rev_re = _extract_input(req_page.text, "expected_revision", form_action="/reissue")
        hash_re = _extract_input(req_page.text, "payload_hash", form_action="/reissue")

        stolen_post = app_client.post(
            f"/decisions/tasks/{task.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_re,
                "expected_revision": rev_re,
                "payload_hash": hash_re,
            },
        )
        assert stolen_post.status_code == 403
        assert stolen_post.headers.get("x-decision-reason") == "csrf_token_invalid"

        # Burned token cannot be replayed by the requester either.
        replay_req = req_client.post(
            f"/decisions/tasks/{task.task_id}/reissue",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_re,
                "expected_revision": rev_re,
                "payload_hash": hash_re,
            },
        )
        assert replay_req.status_code == 403
        assert replay_req.headers.get("x-decision-reason") == "csrf_token_invalid"

    session.expire_all()
    confs = list(
        session.scalars(
            select(TaskConfirmation).where(TaskConfirmation.task_id == task.task_id)
        )
    )
    assert len(confs) == 1
    assert confs[0].confirmation_id == conf.confirmation_id
    assert not any(
        ev.action == AUDIT_HUB_CONFIRMATION_REISSUED
        for ev in session.scalars(select(AuditEvent))
    )


def test_clarification_post_requires_reauth_after_five_minutes(
    engine: Engine, session: Session
) -> None:
    from app.plans.models import ClarificationQuestion
    from app.security.decisions.service import AUDIT_HUB_DECISION_REJECTED

    world = _seed(session)
    clock = _FakeClock()
    now_dt = clock.dt()
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)

    req_plan = register_or_get_request(
        session,
        company_id=world["org"].company.id,
        requester_principal_id=req_p.principal_id,
        requester_employee_id=world["req_emp"].id,
        source="hub_rest",
        idempotency_key="idem_ui_reauth_q_1",
        normalized_input={"action": "archive", "invoice": "inv_reauth_1"},
        now=now_dt,
    ).request
    q_plan = create_clarification_question(
        session,
        actor=req_p,
        request_id=req_plan.request_id,
        scope="plan",
        step_id="archive",
        prompt="请补充归档备注",
        field_schema={
            "memo": {
                "label": "备注",
                "type": "string",
                "required": True,
                "max_length": 40,
            }
        },
        ttl_seconds=900,
        channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
        now=now_dt,
    )
    session.commit()

    app = _hub_app(engine, clock)
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        loc = _login(client, code="code_req", question_id=q_plan.question_id)
        assert loc == f"/decisions/questions/{q_plan.question_id}"
        page = client.get(loc)
        assert page.status_code == 200
        csrf = _extract_input(page.text, "csrf_token", form_action="/answer")
        exp_rev = _extract_input(page.text, "expected_revision", form_action="/answer")

        # Advance 301s: past 5m re-auth window, still inside 15m idle TTL and question TTL.
        clock.advance(301)
        stale_post = client.post(
            f"/decisions/questions/{q_plan.question_id}/answer",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "expected_revision": exp_rev,
                "expected_task_revision": "",
                "expected_task_payload_hash": "",
                "answer.memo": "reauth-check-secret-42",
            },
        )
        assert stale_post.status_code == 401
        assert stale_post.headers.get("x-decision-reason") == "reauth_required"
        assert f"question_id={q_plan.question_id}" in stale_post.text
        assert "reauth=1" in stale_post.text

        # GET while still outside 5m window also prompts re-authentication.
        stale_get = client.get(loc)
        assert stale_get.status_code == 401
        assert stale_get.headers.get("x-decision-reason") == "reauth_required"

        session.expire_all()
        q_mid = session.get(ClarificationQuestion, q_plan.id)
        req_mid = session.get(HubRequest, req_plan.id)
        assert q_mid is not None and q_mid.status == "pending"
        assert req_mid is not None
        assert req_mid.input_revision == 1
        assert req_mid.plan_revision == 1

        # Re-authenticating interactively opens a fresh 5m window and allows submission.
        _login(client, code="code_req", question_id=q_plan.question_id, reauth=True)
        fresh_page = client.get(loc)
        assert fresh_page.status_code == 200
        fresh_csrf = _extract_input(fresh_page.text, "csrf_token", form_action="/answer")
        ok = client.post(
            f"/decisions/questions/{q_plan.question_id}/answer",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": fresh_csrf,
                "expected_revision": exp_rev,
                "expected_task_revision": "",
                "expected_task_payload_hash": "",
                "answer.memo": "reauth-check-secret-42",
            },
        )
        assert ok.status_code == 303, (ok.status_code, ok.headers, ok.text)

    session.expire_all()
    q_after = session.get(ClarificationQuestion, q_plan.id)
    req_after = session.get(HubRequest, req_plan.id)
    assert q_after is not None and q_after.status == "answered"
    assert req_after is not None
    assert req_after.input_revision == 2
    assert req_after.plan_revision == 2

    audits = list(session.scalars(select(AuditEvent)))
    rejected_reauth = [
        ev
        for ev in audits
        if ev.action == AUDIT_HUB_DECISION_REJECTED
        and (ev.details or {}).get("gate") == "clarification"
        and (ev.details or {}).get("reason_code") == "reauth_required"
        and (ev.details or {}).get("question_id") == q_plan.question_id
    ]
    assert len(rejected_reauth) == 1
    assert "reauth-check-secret-42" not in json.dumps([ev.details or {} for ev in audits])


def test_old_confirmation_id_rejected_in_awaiting_approval_and_terminal_states(
    engine: Engine, session: Session
) -> None:
    world = _seed(session, policy_version="1.0.0")
    clock = _FakeClock()
    now_dt = clock.dt()
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)
    app_p = resolve_employee_principal(session, employee_id=world["app_emp"].id)

    task = submit_task(
        session,
        requester=req_p,
        owner=req_p,
        executor=req_p,
        assignee=req_p,
        approver=app_p,
        idempotency_key="idem_old_cid_appr_1",
        goal=task_goal(summary="P3-2 旧确认号进审批页回归"),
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
            "arguments": {"target": "old-cid-approval"},
        },
        sla={"confirmation_channel": "web", "decision_auth_source": "oidc"},
        now=now_dt,
    )
    assert task.state == "awaiting_confirmation"
    conf = session.scalar(
        select(TaskConfirmation)
        .where(TaskConfirmation.task_id == task.task_id)
        .order_by(TaskConfirmation.id)
    )
    assert conf is not None
    session.commit()

    app = _hub_app(engine, clock)
    with closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as confirm_client:
        _login(
            confirm_client,
            code="code_req",
            task_id=task.task_id,
            confirmation_id=conf.confirmation_id,
        )
        confirm_page = confirm_client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert confirm_page.status_code == 200
        csrf_confirm = _extract_input(confirm_page.text, "csrf_token", form_action="/confirm")
        rev_confirm = _extract_input(confirm_page.text, "expected_revision", form_action="/confirm")
        hash_confirm = _extract_input(confirm_page.text, "payload_hash", form_action="/confirm")
        ok_confirm = confirm_client.post(
            f"/decisions/tasks/{task.task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf_confirm,
                "confirmation_id": conf.confirmation_id,
                "expected_revision": rev_confirm,
                "payload_hash": hash_confirm,
            },
        )
        assert ok_confirm.status_code == 303, (
            ok_confirm.status_code,
            ok_confirm.headers,
            ok_confirm.text,
        )
        assert ok_confirm.headers["location"] == f"/decisions/tasks/{task.task_id}"
        assert "confirmation_id=" not in ok_confirm.headers["location"]
        followed = confirm_client.get(ok_confirm.headers["location"])
        assert followed.status_code == 200
        assert "等待独立审批" in followed.text

    session.expire_all()
    task = session.scalar(select(Task).where(Task.task_id == task.task_id))
    assert task is not None
    assert task.state == "awaiting_approval"
    assert task.workflow_instance_id is not None

    fake_cid = "conf_nonexistent_0001"

    def _callback_with(code: str, *, confirmation_id: str | None) -> Any:
        params = {"task_id": task.task_id}
        if confirmation_id is not None:
            params["confirmation_id"] = confirmation_id
        with closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as c:
            start = c.get("/decisions/auth/start", params=params)
            assert start.status_code == 303
            state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
            cb = c.get("/decisions/auth/callback", params={"code": code, "state": state})
            assert DECISION_SESSION_COOKIE_NAME not in c.cookies
            return cb

    # awaiting_approval: company check stays first; old/fake confirmation_id rejected without session.
    cb_out = _callback_with("code_out", confirmation_id=conf.confirmation_id)
    assert cb_out.status_code == 403
    assert cb_out.headers.get("x-decision-reason") == "company_scope_mismatch"

    cb_app_old = _callback_with("code_app", confirmation_id=conf.confirmation_id)
    assert cb_app_old.status_code == 403
    assert cb_app_old.headers.get("x-decision-reason") == "task_confirmation_actor_invalid"

    cb_app_fake = _callback_with("code_app", confirmation_id=fake_cid)
    assert cb_app_fake.status_code == 403
    assert cb_app_fake.headers.get("x-decision-reason") == "task_confirmation_actor_invalid"

    cb_req_old = _callback_with("code_req", confirmation_id=conf.confirmation_id)
    assert cb_req_old.status_code == 403
    assert cb_req_old.headers.get("x-decision-reason") == "replay_detected"

    # Active sessions hitting awaiting_approval with confirmation_id get 409 and NO approval form/CSRF.
    with (
        TestClient(app, base_url=HUB_BASE, follow_redirects=False) as app_client,
        closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as req_client,
    ):
        _login(app_client, code="code_app", task_id=task.task_id)
        app_old = app_client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert app_old.status_code == 409
        assert app_old.headers.get("x-decision-reason") == "task_invalid_transition"
        assert "/approve" not in app_old.text
        assert 'name="expected_revision"' not in app_old.text
        assert 'name="payload_hash"' not in app_old.text

        app_fake = app_client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": fake_cid},
        )
        assert app_fake.status_code == 409
        assert app_fake.headers.get("x-decision-reason") == "task_invalid_transition"
        assert "/approve" not in app_fake.text
        assert 'name="expected_revision"' not in app_fake.text
        assert 'name="payload_hash"' not in app_fake.text

        # Bare approval URL keeps original semantics.
        app_bare = app_client.get(f"/decisions/tasks/{task.task_id}")
        assert app_bare.status_code == 200
        assert "/approve" in app_bare.text

        # Terminal state (denied) rejects confirmation_id instead of falling back to bare task notice.
        task_denied = record_approval(
            session,
            task_id=task.task_id,
            actor=app_p,
            decision="reject",
            now=now_dt + timedelta(seconds=2),
        )
        assert task_denied.state == "denied"
        session.commit()

        cb_req_term = _callback_with("code_req", confirmation_id=conf.confirmation_id)
        assert cb_req_term.status_code == 403
        assert cb_req_term.headers.get("x-decision-reason") == "replay_detected"

        _login(req_client, code="code_req", task_id=task.task_id)
        req_term_old = req_client.get(
            f"/decisions/tasks/{task.task_id}",
            params={"confirmation_id": conf.confirmation_id},
        )
        assert req_term_old.status_code == 409
        assert req_term_old.headers.get("x-decision-reason") == "replay_detected"
        assert "当前无需决定" not in req_term_old.text

        req_term_bare = req_client.get(f"/decisions/tasks/{task.task_id}")
        assert req_term_bare.status_code == 200
        assert "当前无需决定" in req_term_bare.text


def test_clarification_oidc_callback_rejects_answered_expired_cancelled_and_stale_revision(
    engine: Engine, session: Session
) -> None:
    from app.plans.clarifications import (
        answer_clarification_question,
        cancel_clarification_question,
    )
    from app.plans.models import ClarificationQuestion

    world = _seed(session)
    clock = _FakeClock()
    req_p = resolve_employee_principal(session, employee_id=world["req_emp"].id)

    def _new_req_and_question(key: str, *, ttl_seconds: int = 600) -> tuple[HubRequest, Any]:
        req = register_or_get_request(
            session,
            company_id=world["org"].company.id,
            requester_principal_id=req_p.principal_id,
            requester_employee_id=world["req_emp"].id,
            source="hub_rest",
            idempotency_key=f"idem_clar_cb_{key}",
            normalized_input={"action": "archive", "invoice": key},
            now=clock.dt(),
        ).request
        q = create_clarification_question(
            session,
            actor=req_p,
            request_id=req.request_id,
            scope="plan",
            step_id="archive",
            prompt=f"请补充备注 {key}",
            field_schema={
                "memo": {
                    "label": "备注",
                    "type": "string",
                    "required": True,
                    "max_length": 40,
                }
            },
            ttl_seconds=ttl_seconds,
            channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
            now=clock.dt(),
        )
        session.commit()
        return req, q

    app = _hub_app(engine, clock)

    def _cb_question(question_id: str) -> Any:
        with closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as c:
            start = c.get("/decisions/auth/start", params={"question_id": question_id})
            assert start.status_code == 303
            state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
            cb = c.get("/decisions/auth/callback", params={"code": "code_req", "state": state})
            assert DECISION_SESSION_COOKIE_NAME not in c.cookies
            return cb

    # 1. Fresh question works; once answered, OIDC callback rejects before issuing session.
    _req_ans, q_ans = _new_req_and_question("answered")
    with TestClient(app, base_url=HUB_BASE, follow_redirects=False) as client:
        loc = _login(client, code="code_req", question_id=q_ans.question_id)
        assert loc == f"/decisions/questions/{q_ans.question_id}"
        page = client.get(loc)
        assert page.status_code == 200
        csrf = _extract_input(page.text, "csrf_token", form_action="/answer")
        exp_rev = _extract_input(page.text, "expected_revision", form_action="/answer")
        ok = client.post(
            f"/decisions/questions/{q_ans.question_id}/answer",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "expected_revision": exp_rev,
                "expected_task_revision": "",
                "expected_task_payload_hash": "",
                "answer.memo": "done-memo",
            },
        )
        assert ok.status_code == 303

    cb_ans = _cb_question(q_ans.question_id)
    assert cb_ans.status_code == 403
    assert cb_ans.headers.get("x-decision-reason") == "replay_detected"

    # 2. Expired question (TTL elapsed while still pending) rejected before issuing session.
    _req_exp, q_exp = _new_req_and_question("expired", ttl_seconds=60)
    clock.advance(61)
    cb_exp = _cb_question(q_exp.question_id)
    assert cb_exp.status_code == 403
    assert cb_exp.headers.get("x-decision-reason") == "clarification_expired"

    # 3. Cancelled question rejected before issuing session.
    _req_can, q_can = _new_req_and_question("cancelled")
    cancel_clarification_question(
        session, question_id=q_can.question_id, actor=req_p, now=clock.dt()
    )
    session.commit()
    cb_can = _cb_question(q_can.question_id)
    assert cb_can.status_code == 403
    assert cb_can.headers.get("x-decision-reason") == "clarification_cancelled"

    # 4. Stale plan_revision question rejected, while a new question at current revision succeeds.
    req_stale, q_bump = _new_req_and_question("stale")
    res_bump = answer_clarification_question(
        session,
        question_id=q_bump.question_id,
        actor=req_p,
        answers={"memo": "bump-memo"},
        channel="web",
        expected_channel_identity_ref=world["req_ref"],
        expected_revision=1,
        now=clock.dt(),
    )
    session.commit()
    assert res_bump.input_revision == 2
    assert res_bump.plan_revision == 2

    q_stale = ClarificationQuestion(
        question_id="clarq_stale_cb_rev_0001",
        company_id=world["org"].company.id,
        request_id=req_stale.id,
        requester_principal_id=req_p.principal_id,
        requester_employee_id=world["req_emp"].id,
        scope="plan",
        plan_revision=1,
        step_id="draft",
        prompt="旧版本成本中心",
        field_schema={
            "cost_center": {
                "label": "成本中心",
                "type": "string",
                "required": True,
                "max_length": 32,
            }
        },
        allowed_fields=["cost_center"],
        channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
        status="pending",
        issued_at=clock.dt(),
        expires_at=clock.dt() + timedelta(minutes=10),
    )
    session.add(q_stale)
    session.commit()
    cb_stale = _cb_question(q_stale.question_id)
    assert cb_stale.status_code == 403
    assert cb_stale.headers.get("x-decision-reason") == "clarification_revision_mismatch"

    q_fresh = create_clarification_question(
        session,
        actor=req_p,
        request_id=req_stale.request_id,
        scope="plan",
        step_id="draft",
        prompt="新版本成本中心",
        field_schema={
            "cost_center": {
                "label": "成本中心",
                "type": "string",
                "required": True,
                "max_length": 32,
            }
        },
        ttl_seconds=600,
        channel_binding={"channel": "web", "channel_identity_ref": world["req_ref"]},
        now=clock.dt(),
    )
    assert q_fresh.plan_revision == 2
    session.commit()
    with closing(TestClient(app, base_url=HUB_BASE, follow_redirects=False)) as fresh_client:
        loc_fresh = _login(fresh_client, code="code_req", question_id=q_fresh.question_id)
        assert loc_fresh == f"/decisions/questions/{q_fresh.question_id}"
