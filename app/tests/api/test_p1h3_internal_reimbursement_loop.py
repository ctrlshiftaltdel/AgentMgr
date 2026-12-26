"""End-to-end & contract tests for P1H-3 internal reimbursement loop (Issue #170).

Covers every P1H-3 acceptance criterion in a zero-Nextcloud environment:
1. Independent Hub startup & discovery with zero Nextcloud/B2/internal-token config;
2. Full closed loop via ``/api/v1/`` and ``/mcp``: submit (server-side directory
   approver resolution, zero client ``approver_employee_id``) -> real
   ``/decisions/`` OIDC human confirmation (asserting visible tool name & amount)
   + independent approver approval -> execute via existing task path &
   pre-registered ``internal.reimbursement@1.0.0`` adapter -> query ->
   sanitized audit trail;
3. Cancel (``awaiting_confirmation``, ``awaiting_approval``, ``queued``, plus
   terminal 409) and Reject (``/decisions/``) full paths: refuses execution
   afterward, releases ``BusinessOperation`` writer to ``failed_no_side_effects``,
   preserves complete audit trail;
4. Negative guard matrix: direct bypass attempts, Hub Token on ``/decisions/``,
   pre-Pydantic 401 on missing/B1/forged-header invalid JSON, read/write scope
   isolation, same-company non-participant isolation, cross-company isolation
   (including cross-company ``category_id``), revoked bound token fail-closed,
   B1 ``advisory`` task execution refusal, 3-layer deduplication conflicts,
   suspended service fail-closed, and mid-transaction savepoint rollback.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from decimal import Decimal
import json
import os
import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.api.mcp import nextcloud_gateway
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    suspend_service,
    verify_capability,
    verify_service,
)
from app.expense.models import CostCenter, ExpenseCategory, ExpenseClaim, ExpenseLine
from app.governance.policies import DEFAULT_POLICY_SET_ID
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
from app.identity.models import EmployeeChannelBinding, EmployeeRole, Role
from app.plans.models import BusinessOperation, HubRequest
from app.security.decisions.config import HubDecisionSettings
from app.security.decisions.oidc import (
    HumanIdentityVerificationError,
    OidcVerifiedIdentity,
)
from app.security.decisions.service import HubDecisionService
from app.security.decisions.session import DECISION_SESSION_COOKIE_NAME
from app.tasks.service import submit_task
from app.tests.catalog_helpers import publish_catalog_capabilities
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import make_org, publish_policy

HUB_BASE = "https://hub.example.test"
HUB_ORIGIN = "https://hub.example.test"
DECISION_SECRET = b"p1h3-hub-decision-test-secret-32bytes!!"
ISSUER = "https://idp.example.test"
SERVICE_KEY = "internal_reimbursement"
CONNECTOR_ID = f"conn_{SERVICE_KEY}"

MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


class _FakeClock:
    def __init__(self, start: float | None = None) -> None:
        self.now = datetime.now(UTC).timestamp() if start is None else start

    def __call__(self) -> float:
        return self.now


class _PluggableOidcVerifier:
    def __init__(self, code_to_subject: dict[str, str], clock: _FakeClock) -> None:
        self.code_to_subject = dict(code_to_subject)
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
        subject = self.code_to_subject.get(code)
        if subject is None:
            raise HumanIdentityVerificationError("unknown_code")
        return OidcVerifiedIdentity(
            issuer=settings.oidc_issuer,
            subject=subject,
            auth_time=int(self.clock()),
        )


def _decision_settings() -> HubDecisionSettings:
    return HubDecisionSettings(
        oidc_issuer=ISSUER,
        oidc_authorize_url=f"{ISSUER}/authorize",
        oidc_token_url=f"{ISSUER}/token",
        oidc_userinfo_url=None,
        oidc_client_id="hub-p1h3-ci",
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
        assert form_match is not None, f"missing form ending with {form_action!r}"
        search_html = form_match.group(1)
    match = re.search(rf'name="{re.escape(name)}"\s+value="([^"]*)"', search_html)
    assert match is not None, f"missing input {name!r}"
    return match.group(1)


def _login_human(
    client: TestClient,
    *,
    task_id: str,
    code: str,
    confirmation_id: str | None = None,
) -> None:
    params: dict[str, str] = {"task_id": task_id}
    if confirmation_id:
        params["confirmation_id"] = confirmation_id
    start = client.get("/decisions/auth/start", params=params)
    assert start.status_code == 303, start.text
    qs = parse_qs(urlsplit(start.headers["location"]).query)
    cb = client.get(
        "/decisions/auth/callback",
        params={"code": code, "state": qs["state"][0]},
    )
    assert cb.status_code == 303, (cb.status_code, cb.headers, cb.text)
    assert DECISION_SESSION_COOKIE_NAME in client.cookies


def _confirm_on_decisions_page(
    hub_app: Any,
    *,
    task_id: str,
    decision_url: str,
    code: str,
    expected_snippets: tuple[str, ...] = (),
) -> str:
    qs = parse_qs(urlsplit(decision_url).query)
    confirmation_id = qs.get("confirmation_id", [None])[0]
    human = TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False)
    try:
        _login_human(
            human,
            task_id=task_id,
            code=code,
            confirmation_id=confirmation_id,
        )
        page = human.get(decision_url)
        assert page.status_code == 200, page.text
        for snippet in expected_snippets:
            assert snippet in page.text, f"expected {snippet!r} in decision page HTML"
        csrf = _extract_input(page.text, "csrf_token", form_action="/confirm")
        rev = _extract_input(page.text, "expected_revision", form_action="/confirm")
        phash = _extract_input(page.text, "payload_hash", form_action="/confirm")
        conf_id = _extract_input(page.text, "confirmation_id", form_action="/confirm")
        res = human.post(
            f"/decisions/tasks/{task_id}/confirm",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "confirmation_id": conf_id,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert res.status_code == 303, (res.status_code, res.headers, res.text)
        return page.text
    finally:
        human.close()


def _decide_approval_on_decisions_page(
    hub_app: Any,
    *,
    task_id: str,
    code: str,
    decision: str,
    expected_snippets: tuple[str, ...] = (),
) -> str:
    human = TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False)
    try:
        _login_human(human, task_id=task_id, code=code)
        page = human.get(f"/decisions/tasks/{task_id}")
        assert page.status_code == 200, page.text
        for snippet in expected_snippets:
            assert snippet in page.text, f"expected {snippet!r} in approval page HTML"
        csrf = _extract_input(page.text, "csrf_token", form_action="/approve")
        rev = _extract_input(page.text, "expected_revision", form_action="/approve")
        phash = _extract_input(page.text, "payload_hash", form_action="/approve")
        res = human.post(
            f"/decisions/tasks/{task_id}/approve",
            headers={"Origin": HUB_ORIGIN},
            data={
                "csrf_token": csrf,
                "decision": decision,
                "expected_revision": rev,
                "payload_hash": phash,
            },
        )
        assert res.status_code == 303, (res.status_code, res.headers, res.text)
        return page.text
    finally:
        human.close()


def _mcp_call(
    client: TestClient,
    *,
    token: str,
    tool_name: str,
    arguments: dict[str, Any],
    rpc_id: int = 10,
) -> dict[str, Any]:
    res = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert "result" in body, body
    assert not body["result"].get("isError", False), body
    return json.loads(body["result"]["content"][0]["text"])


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


def _seed_reimbursement_world(session: Session) -> dict[str, Any]:
    now = datetime.now(UTC)
    org = make_org(session)
    # Bind manager_id so server-side directory resolution deterministically
    # resolves org.manager as the independent approver for org.employee.
    org.employee.manager_id = org.manager.id
    session.flush()

    # Expense reference data for Company A
    category = ExpenseCategory(
        company_id=org.company.id,
        code="TRAVEL",
        name="差旅费",
        status="active",
    )
    cost_center = CostCenter(
        company_id=org.company.id,
        code="CC-OPS",
        name="运营中心",
        status="active",
    )
    session.add_all([category, cost_center])
    session.flush()

    # Governance policy under DEFAULT_POLICY_SET_ID
    rules = [
        {
            "rule_id": "reimb_submit_dual_gate",
            "capability": "reimbursement.claim.create_and_submit@1.0.0",
            "allowed_execution_modes": ["governed_resource_access"],
            "allowed_scope_types": ["connector"],
            "allowed_connector_ids": [CONNECTOR_ID],
            "allowed_data_classifications": ["public", "internal", "confidential"],
            "required_confirmation": True,
            "required_approval": True,
            "max_calls": 1,
            "max_runtime_seconds": 300,
            "ttl_seconds": 3600,
        },
        {
            "rule_id": "reimb_read_direct",
            "capability": "reimbursement.claim.read@1.0.0",
            "allowed_execution_modes": ["governed_resource_access"],
            "allowed_scope_types": ["connector"],
            "allowed_connector_ids": [CONNECTOR_ID],
            "allowed_data_classifications": ["public", "internal", "confidential"],
            "required_confirmation": False,
            "required_approval": False,
            "max_calls": 1,
            "max_runtime_seconds": 300,
            "ttl_seconds": 3600,
        },
        {
            "rule_id": "b1_advisory_rule",
            "capability": "expense.read@1.0.0",
            "allowed_execution_modes": ["advisory"],
            "allowed_scope_types": ["self"],
            "allowed_data_classifications": ["internal"],
            "required_confirmation": False,
            "required_approval": False,
            "max_calls": 1,
            "max_runtime_seconds": 300,
            "ttl_seconds": 3600,
        },
    ]
    publish_policy(
        session,
        org,
        policy_set_id=DEFAULT_POLICY_SET_ID,
        rules=rules,
        hard_denies=[],
    )

    # Register, verify, and publish internal_in_process reimbursement service
    from app.tests.dispatch.helpers import capability_declaration

    svc = register_service(
        session,
        {
            "service_key": SERVICE_KEY,
            "name": "Internal Reimbursement Service",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": "internal.reimbursement",
            "internal_adapter_version": "1.0.0",
            "auth_mode": "none",
        },
        actor_id=org.admin.id,
    )
    svc = verify_service(session, svc.id, actor_id=org.admin.id)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=svc.contract_hash,
    )

    submit_decl = capability_declaration(
        internal_operation="claim.create_and_submit",
        risk={"level": "medium", "side_effects": ["write"]},
        confirmation_policy="confirm_and_approve",
        required_permissions=[
            "expense_claim/create/own",
            "expense_claim/submit/own",
        ],
    )
    submit_decl.pop("request_template", None)
    cap_submit = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="reimbursement.claim.create_and_submit",
        tool_contract_version="1.0.0",
        declaration=submit_decl,
        actor_id=org.admin.id,
    )
    cap_submit = verify_capability(session, cap_submit.id, actor_id=org.admin.id)
    cap_submit = publish_capability(
        session,
        cap_submit.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=cap_submit.tool_contract_hash,
    )

    read_decl = capability_declaration(
        internal_operation="claim.read",
        risk={"level": "low", "side_effects": ["read_only"]},
        confirmation_policy="none",
        required_permissions=["expense_claim/read/own"],
    )
    read_decl.pop("request_template", None)
    cap_read = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="reimbursement.claim.read",
        tool_contract_version="1.0.0",
        declaration=read_decl,
        actor_id=org.admin.id,
    )
    cap_read = verify_capability(session, cap_read.id, actor_id=org.admin.id)
    cap_read = publish_capability(
        session,
        cap_read.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=cap_read.tool_contract_hash,
    )

    # Same-company non-participant peer employee (no manager/approver role)
    peer_a = Employee(
        company_id=org.company.id,
        employee_no="P1H3-PEER-A",
        status="active",
    )
    session.add(peer_a)
    session.flush()

    # Company B + outsider + Company B category for cross-company negative tests
    co_b = Company(name="P1H3 Outsider Co B", status="active")
    session.add(co_b)
    session.flush()
    outsider_b = Employee(
        company_id=co_b.id,
        employee_no="P1H3-OUT-B",
        status="active",
    )
    admin_b = Employee(
        company_id=co_b.id,
        employee_no="P1H3-ADM-B",
        status="active",
    )
    category_b = ExpenseCategory(
        company_id=co_b.id,
        code="TRAVEL-B",
        name="B公司差旅费",
        status="active",
    )
    session.add_all([outsider_b, admin_b, category_b])
    session.flush()
    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
    assert emp_role is not None and sysadmin_role is not None
    session.add_all(
        [
            EmployeeRole(employee_id=peer_a.id, role_id=emp_role.id),
            EmployeeRole(employee_id=outsider_b.id, role_id=emp_role.id),
            EmployeeRole(employee_id=admin_b.id, role_id=sysadmin_role.id),
        ]
    )

    # OIDC channel bindings for human decision pages
    for emp, sub in (
        (org.employee, "oidc-p1h3-req"),
        (org.manager, "oidc-p1h3-app"),
        (outsider_b, "oidc-p1h3-out-b"),
    ):
        session.add(
            EmployeeChannelBinding(
                employee_id=emp.id,
                channel_type="oidc",
                external_user_id=sub,
                status="active",
                verified_at=now,
            )
        )
    session.flush()

    admin_p = Principal(employee_id=org.admin.id, company_id=org.company.id)
    req_tok = issue_token(
        session,
        principal=admin_p,
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    req_read_only_tok = issue_token(
        session,
        principal=admin_p,
        employee_id=org.employee.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    req_write_only_tok = issue_token(
        session,
        principal=admin_p,
        employee_id=org.employee.id,
        scopes=("hub.write",),
        ttl=3600,
    )
    peer_tok = issue_token(
        session,
        principal=admin_p,
        employee_id=peer_a.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    outsider_tok = issue_token(
        session,
        principal=Principal(employee_id=admin_b.id, company_id=co_b.id),
        employee_id=outsider_b.id,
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
        "approver_a": org.manager,
        "peer_a": peer_a,
        "outsider_b": outsider_b,
        "category": category,
        "category_b": category_b,
        "cost_center": cost_center,
        "service": svc,
        "req_tok": req_tok,
        "req_read_only_tok": req_read_only_tok,
        "req_write_only_tok": req_write_only_tok,
        "peer_tok": peer_tok,
        "outsider_tok": outsider_tok,
    }


def _unset_nextcloud_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in list(os.environ):
        if key.startswith("AJAIMGR_NEXTCLOUD_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("AJAIMGR_INTERNAL_TOKEN", raising=False)
    monkeypatch.delenv(nextcloud_gateway.ENABLE_NEXTCLOUD_B2_ENV, raising=False)
    assert nextcloud_gateway.is_b2_enabled() is False


def _make_hub_app(engine: Engine, clock: _FakeClock) -> Any:
    verifier = _PluggableOidcVerifier(
        {
            "code_req": "oidc-p1h3-req",
            "code_app": "oidc-p1h3-app",
            "code_out": "oidc-p1h3-out-b",
        },
        clock=clock,
    )
    decision_service = HubDecisionService(
        settings=_decision_settings(),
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
    return create_hub_app(
        session_factory=factory,
        security_config=sec_cfg,
        decision_service=decision_service,
    )


def test_p1h3_full_internal_reimbursement_loop_zero_nextcloud_rest_and_mcp(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _unset_nextcloud_env(monkeypatch)
    world = _seed_reimbursement_world(session)
    clock = _FakeClock()
    hub_app = _make_hub_app(engine, clock)
    auth_headers = {"Authorization": f"Bearer {world['req_tok'].plaintext_token}"}

    with TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False) as client:
        # 1. Discovery via /api/v1/services and /api/v1/capabilities
        svcs_res = client.get("/api/v1/services", headers=auth_headers)
        assert svcs_res.status_code == 200, svcs_res.text
        svcs = svcs_res.json()["services"]
        assert [s["service_key"] for s in svcs] == [SERVICE_KEY]
        assert svcs[0]["driver_kind"] == "internal_in_process"

        caps_res = client.get("/api/v1/capabilities", headers=auth_headers)
        assert caps_res.status_code == 200, caps_res.text
        cap_names = {c["hub_tool_name"] for c in caps_res.json()["capabilities"]}
        assert cap_names == {
            "reimbursement.claim.create_and_submit",
            "reimbursement.claim.read",
        }

        # 2. Submit single-step reimbursement via POST /api/v1/requests
        #    (zero client-supplied approver_employee_id; server resolves from directory)
        submit_payload = {
            "idempotency_key": "p1h3-reimb-happy-001",
            "hub_tool_name": "reimbursement.claim.create_and_submit",
            "summary": "差旅报销内部闭环提交",
            "payload": {
                "currency": "CNY",
                "lines": [
                    {
                        "expense_date": "2026-12-20",
                        "category_id": world["category"].id,
                        "cost_center_id": world["cost_center"].id,
                        "description": "高铁票",
                        "amount": "128.50",
                        "tax_amount": "0.00",
                    }
                ],
            },
        }
        sub_res = client.post(
            "/api/v1/requests", json=submit_payload, headers=auth_headers
        )
        assert sub_res.status_code == 200, sub_res.text
        sub_data = sub_res.json()
        assert sub_data["replayed"] is False
        assert sub_data["state"] == "awaiting_confirmation"
        assert isinstance(sub_data["operation_key"], str) and sub_data["operation_key"]
        assert sub_data["decision_url"].startswith(
            f"/decisions/tasks/{sub_data['task_id']}"
        )
        task_id = sub_data["task_id"]
        request_id = sub_data["request_id"]
        operation_id = sub_data["operation_id"]

        # 3. Cannot execute before /decisions/ confirmation
        early_exec1 = client.post(
            f"/api/v1/tasks/{task_id}/execute", headers=auth_headers
        )
        assert early_exec1.status_code == 409
        assert early_exec1.json()["error"]["code"] == "task_not_executable"

        # 4. Human confirms on real /decisions/ page (OIDC session);
        #    verify operation summary visibly renders tool name & amount.
        _confirm_on_decisions_page(
            hub_app,
            task_id=task_id,
            decision_url=sub_data["decision_url"],
            code="code_req",
            expected_snippets=(
                "reimbursement.claim.create_and_submit",
                "CNY",
                "128.50",
            ),
        )
        t_after_conf = client.get(f"/api/v1/tasks/{task_id}", headers=auth_headers)
        assert t_after_conf.status_code == 200
        assert t_after_conf.json()["state"] == "awaiting_approval"
        assert t_after_conf.json()["operation_key"] == sub_data["operation_key"]

        # 5. Cannot execute before independent approval
        early_exec2 = client.post(
            f"/api/v1/tasks/{task_id}/execute", headers=auth_headers
        )
        assert early_exec2.status_code == 409
        assert early_exec2.json()["error"]["code"] == "task_not_executable"

        # 6. Independent directory-resolved approver approves on real /decisions/ page
        _decide_approval_on_decisions_page(
            hub_app,
            task_id=task_id,
            code="code_app",
            decision="approve",
            expected_snippets=(
                "reimbursement.claim.create_and_submit",
                "128.50",
            ),
        )
        t_queued = client.get(f"/api/v1/tasks/{task_id}", headers=auth_headers)
        assert t_queued.status_code == 200
        assert t_queued.json()["state"] == "queued"

        # 7. Execute via existing task path -> internal.reimbursement@1.0.0
        exec_res = client.post(
            f"/api/v1/tasks/{task_id}/execute", headers=auth_headers
        )
        assert exec_res.status_code == 200, exec_res.text
        exec_data = exec_res.json()
        assert exec_data["state"] == "succeeded"
        adapter_out = exec_data["result"]["adapter_output"]
        assert adapter_out["status"] == "submitted"
        assert adapter_out["currency"] == "CNY"
        assert adapter_out["total_amount"] == "128.50"
        assert adapter_out["line_count"] == 1
        claim_id = adapter_out["claim_id"]
        assert len(exec_data["attempts"]) == 1
        assert exec_data["attempts"][0]["state"] == "succeeded"
        assert len(exec_data["audit_events"]) >= 4

        # 7b. Cancelling a terminal succeeded task returns 409
        cancel_done = client.post(
            f"/api/v1/tasks/{task_id}/cancel", headers=auth_headers
        )
        assert cancel_done.status_code == 409

        # 8. Query request, task list, and task result
        req_get = client.get(f"/api/v1/requests/{request_id}", headers=auth_headers)
        assert req_get.status_code == 200
        assert req_get.json()["status"] == "completed"
        assert req_get.json()["tasks"][0]["task_id"] == task_id

        tasks_list = client.get(
            "/api/v1/tasks", params={"state": "succeeded"}, headers=auth_headers
        )
        assert tasks_list.status_code == 200
        assert any(t["task_id"] == task_id for t in tasks_list.json()["tasks"])

        res_get = client.get(f"/api/v1/tasks/{task_id}/result", headers=auth_headers)
        assert res_get.status_code == 200
        assert res_get.json()["result"]["adapter_output"]["claim_id"] == claim_id

        # 9. Verify real ExpenseClaim & BusinessOperation state in DB
        session.expire_all()
        claim = session.get(ExpenseClaim, claim_id)
        assert claim is not None
        assert claim.status == "submitted"
        assert claim.total_amount == Decimal("128.50")

        op_row = session.scalar(
            select(BusinessOperation).where(
                BusinessOperation.operation_id == operation_id
            )
        )
        assert op_row is not None
        assert op_row.status == "succeeded"
        assert op_row.active_writer_task_id == task_id

        # 10. MCP /mcp parity: submit + execute + result for read-only claim.read
        mcp_sub = _mcp_call(
            client,
            token=world["req_tok"].plaintext_token,
            tool_name="hub.requests.submit",
            arguments={
                "idempotency_key": "p1h3-mcp-read-001",
                "hub_tool_name": "reimbursement.claim.read",
                "payload": {"claim_id": claim_id},
            },
            rpc_id=21,
        )
        assert mcp_sub["state"] == "queued"
        mcp_exec = _mcp_call(
            client,
            token=world["req_tok"].plaintext_token,
            tool_name="hub.tasks.execute",
            arguments={"task_id": mcp_sub["task_id"]},
            rpc_id=22,
        )
        assert mcp_exec["state"] == "succeeded"
        assert mcp_exec["result"]["adapter_output"]["claim_id"] == claim_id
        assert mcp_exec["result"]["adapter_output"]["total_amount"] == "128.50"

        mcp_res = _mcp_call(
            client,
            token=world["req_tok"].plaintext_token,
            tool_name="hub.results.get",
            arguments={"task_id": mcp_sub["task_id"]},
            rpc_id=23,
        )
        assert mcp_res["state"] == "succeeded"

        # 10b. Same-company non-participant peer cannot read another employee's claim
        peer_headers = {"Authorization": f"Bearer {world['peer_tok'].plaintext_token}"}
        peer_read_sub = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-peer-read-claim",
                "hub_tool_name": "reimbursement.claim.read",
                "payload": {"claim_id": claim_id},
            },
            headers=peer_headers,
        )
        assert peer_read_sub.status_code == 200
        peer_read_exec = client.post(
            f"/api/v1/tasks/{peer_read_sub.json()['task_id']}/execute",
            headers=peer_headers,
        )
        assert peer_read_exec.status_code == 200
        assert peer_read_exec.json()["state"] == "failed"
        assert peer_read_exec.json()["attempts"][0]["error_code"] == "forbidden"

    # 11. Sanitized audit check: no plaintext Hub token anywhere in audit_events
    all_audits = json.dumps(
        [ev.details or {} for ev in session.scalars(select(AuditEvent))]
    )
    assert world["req_tok"].plaintext_token not in all_audits


def test_p1h3_cancel_and_reject_full_paths(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _unset_nextcloud_env(monkeypatch)
    world = _seed_reimbursement_world(session)
    clock = _FakeClock()
    hub_app = _make_hub_app(engine, clock)
    auth_headers = {"Authorization": f"Bearer {world['req_tok'].plaintext_token}"}

    def _base_payload(idem: str, op_key: str) -> dict[str, Any]:
        return {
            "idempotency_key": idem,
            "hub_tool_name": "reimbursement.claim.create_and_submit",
            "operation_key": op_key,
            "payload": {
                "currency": "CNY",
                "lines": [
                    {
                        "expense_date": "2026-12-21",
                        "category_id": world["category"].id,
                        "description": "取消与驳回测试",
                        "amount": "88.00",
                    }
                ],
            },
        }

    with TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False) as client:
        # Path A: Cancel while awaiting_confirmation via /api/v1/requests/{id}/cancel
        s1 = client.post(
            "/api/v1/requests",
            json=_base_payload("p1h3-cancel-conf-1", "op-cancel-conf-1"),
            headers=auth_headers,
        ).json()
        assert s1["state"] == "awaiting_confirmation"
        c1 = client.post(
            f"/api/v1/requests/{s1['request_id']}/cancel", headers=auth_headers
        )
        assert c1.status_code == 200, c1.text
        assert c1.json()["state"] == "cancelled"

        # Executing cancelled task is refused (409)
        ex1 = client.post(
            f"/api/v1/tasks/{s1['task_id']}/execute", headers=auth_headers
        )
        assert ex1.status_code == 409
        assert ex1.json()["error"]["code"] == "task_not_executable"

        # Path B: Cancel while awaiting_approval via /api/v1/tasks/{id}/cancel
        s_appr = client.post(
            "/api/v1/requests",
            json=_base_payload("p1h3-cancel-appr-1", "op-cancel-appr-1"),
            headers=auth_headers,
        ).json()
        _confirm_on_decisions_page(
            hub_app,
            task_id=s_appr["task_id"],
            decision_url=s_appr["decision_url"],
            code="code_req",
        )
        c_appr = client.post(
            f"/api/v1/tasks/{s_appr['task_id']}/cancel", headers=auth_headers
        )
        assert c_appr.status_code == 200, c_appr.text
        assert c_appr.json()["state"] == "cancelled"
        assert (
            client.post(
                f"/api/v1/tasks/{s_appr['task_id']}/execute", headers=auth_headers
            ).status_code
            == 409
        )

        # Path C: Cancel while queued (after confirm + approve) via /api/v1/tasks/{id}/cancel
        s2 = client.post(
            "/api/v1/requests",
            json=_base_payload("p1h3-cancel-queued-1", "op-cancel-queued-1"),
            headers=auth_headers,
        ).json()
        _confirm_on_decisions_page(
            hub_app,
            task_id=s2["task_id"],
            decision_url=s2["decision_url"],
            code="code_req",
        )
        _decide_approval_on_decisions_page(
            hub_app,
            task_id=s2["task_id"],
            code="code_app",
            decision="approve",
        )
        c2 = client.post(
            f"/api/v1/tasks/{s2['task_id']}/cancel", headers=auth_headers
        )
        assert c2.status_code == 200, c2.text
        assert c2.json()["state"] == "cancelled"
        assert c2.json()["stop_confirmed"] is True

        ex2 = client.post(
            f"/api/v1/tasks/{s2['task_id']}/execute", headers=auth_headers
        )
        assert ex2.status_code == 409

        # Path D: Independent approver rejects on real /decisions/ page
        s3 = client.post(
            "/api/v1/requests",
            json=_base_payload("p1h3-reject-1", "op-reject-1"),
            headers=auth_headers,
        ).json()
        _confirm_on_decisions_page(
            hub_app,
            task_id=s3["task_id"],
            decision_url=s3["decision_url"],
            code="code_req",
        )
        _decide_approval_on_decisions_page(
            hub_app,
            task_id=s3["task_id"],
            code="code_app",
            decision="reject",
        )
        t3 = client.get(f"/api/v1/tasks/{s3['task_id']}/result", headers=auth_headers)
        assert t3.status_code == 200
        assert t3.json()["state"] == "denied"
        assert len(t3.json()["audit_events"]) >= 3

        ex3 = client.post(
            f"/api/v1/tasks/{s3['task_id']}/execute", headers=auth_headers
        )
        assert ex3.status_code == 409
        assert ex3.json()["error"]["code"] == "task_not_executable"

    # Verify all 4 BusinessOperations released cleanly to failed_no_side_effects,
    # and ZERO ExpenseClaim rows were created.
    session.expire_all()
    for op_id, expected_req_status in (
        (s1["operation_id"], "cancelled"),
        (s_appr["operation_id"], "cancelled"),
        (s2["operation_id"], "cancelled"),
        (s3["operation_id"], "failed"),
    ):
        op_row = session.scalar(
            select(BusinessOperation).where(BusinessOperation.operation_id == op_id)
        )
        assert op_row is not None
        assert op_row.status == "failed_no_side_effects"
        assert op_row.active_writer_task_id is None
        req_row = session.get(HubRequest, op_row.first_request_id)
        assert req_row is not None
        assert req_row.status == expected_req_status

    assert list(session.scalars(select(ExpenseClaim)).all()) == []

    # Recovery check: re-submitting same operation_key with identical content
    # after cancel/reject succeeds with a fresh task on the released operation.
    with TestClient(
        _make_hub_app(engine, clock), base_url=HUB_BASE, follow_redirects=False
    ) as client:
        retry_after_cancel = client.post(
            "/api/v1/requests",
            json=_base_payload("p1h3-retry-after-cancel-1", "op-cancel-conf-1"),
            headers=auth_headers,
        )
        assert retry_after_cancel.status_code == 200, retry_after_cancel.text
        assert retry_after_cancel.json()["replayed"] is False
        assert retry_after_cancel.json()["task_id"] != s1["task_id"]
        assert retry_after_cancel.json()["operation_id"] == s1["operation_id"]

        retry_after_reject = client.post(
            "/api/v1/requests",
            json=_base_payload("p1h3-retry-after-reject-1", "op-reject-1"),
            headers=auth_headers,
        )
        assert retry_after_reject.status_code == 200, retry_after_reject.text
        assert retry_after_reject.json()["replayed"] is False
        assert retry_after_reject.json()["task_id"] != s3["task_id"]
        assert retry_after_reject.json()["operation_id"] == s3["operation_id"]


def test_p1h3_negative_guards_security_dedup_and_suspended_service(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _unset_nextcloud_env(monkeypatch)
    world = _seed_reimbursement_world(session)
    clock = _FakeClock()
    hub_app = _make_hub_app(engine, clock)
    auth_a = {"Authorization": f"Bearer {world['req_tok'].plaintext_token}"}
    auth_read_only = {
        "Authorization": f"Bearer {world['req_read_only_tok'].plaintext_token}"
    }
    auth_write_only = {
        "Authorization": f"Bearer {world['req_write_only_tok'].plaintext_token}"
    }
    auth_peer = {"Authorization": f"Bearer {world['peer_tok'].plaintext_token}"}
    auth_b = {"Authorization": f"Bearer {world['outsider_tok'].plaintext_token}"}

    valid_lines = [
        {
            "expense_date": "2026-12-22",
            "category_id": world["category"].id,
            "description": "守卫测试",
            "amount": "50.00",
        }
    ]

    with TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False) as client:
        # 1. Pre-Pydantic ASGI auth guard on /api/v1/: missing token, B1 token,
        #    and forged X-Employee-Id with INVALID body all return 401 (never 422).
        assert (
            client.post("/api/v1/requests", json={"bad": True}).status_code == 401
        )
        assert (
            client.post(
                "/api/v1/requests",
                json={"bad": True},
                headers={"Authorization": "Bearer legacy-b1-internal-token"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/v1/requests",
                json={"bad": True},
                headers={**auth_a, "X-Employee-Id": str(world["admin_a"].id)},
            ).status_code
            == 401
        )

        # 2. Client-supplied approver_employee_id is rejected (422 extra="forbid",
        #    and 400 if smuggled inside payload).
        client_app = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-neg-client-app",
                "hub_tool_name": "reimbursement.claim.create_and_submit",
                "approver_employee_id": world["requester_a"].id,
                "payload": {"currency": "CNY", "lines": valid_lines},
            },
            headers=auth_a,
        )
        assert client_app.status_code == 422

        smuggled_app = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-neg-smuggled-app",
                "hub_tool_name": "reimbursement.claim.create_and_submit",
                "payload": {
                    "approver_employee_id": world["approver_a"].id,
                    "currency": "CNY",
                    "lines": valid_lines,
                },
            },
            headers=auth_a,
        )
        assert smuggled_app.status_code == 400

        # 2b. Summary-spoofing / unknown payload keys rejected fail-closed at submit
        for idx, bad_payload in enumerate(
            (
                {
                    "tool_name": "reimbursement.claim.read",
                    "currency": "CNY",
                    "lines": valid_lines,
                },
                {
                    "arguments": {"amount": "0.01"},
                    "currency": "CNY",
                    "lines": valid_lines,
                },
                {
                    "currency": "CNY",
                    "lines": [{**valid_lines[0], "extra_bait": "0.01"}],
                },
            )
        ):
            spoof_res = client.post(
                "/api/v1/requests",
                json={
                    "idempotency_key": f"p1h3-spoof-{idx}",
                    "hub_tool_name": "reimbursement.claim.create_and_submit",
                    "payload": bad_payload,
                },
                headers=auth_a,
            )
            assert spoof_res.status_code == 400, spoof_res.text
            assert spoof_res.json()["error"]["code"] == "invalid_request"

        # 2c. NUL byte DataError sanitized to 422 JSON (no SQL/DB traceback leak)
        nul_res = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-nul-byte-001",
                "hub_tool_name": "reimbursement.claim.create_and_submit",
                "summary": "bad\u0000summary",
                "payload": {"currency": "CNY", "lines": valid_lines},
            },
            headers=auth_a,
        )
        assert nul_res.status_code == 422, nul_res.text
        assert nul_res.json()["error"]["code"] == "validation_error"
        assert "psycopg" not in nul_res.text.lower()
        assert "sqlalchemy" not in nul_res.text.lower()

        # 3. Scope isolation: hub.read-only refused on write; hub.write-only refused on read
        assert (
            client.post(
                "/api/v1/requests",
                json={
                    "idempotency_key": "p1h3-ro-submit",
                    "hub_tool_name": "reimbursement.claim.create_and_submit",
                    "payload": {"currency": "CNY", "lines": valid_lines},
                },
                headers=auth_read_only,
            ).status_code
            == 403
        )
        assert client.get("/api/v1/services", headers=auth_write_only).status_code == 403
        assert (
            client.get("/api/v1/capabilities", headers=auth_write_only).status_code
            == 403
        )
        assert client.get("/api/v1/tasks", headers=auth_write_only).status_code == 403

        # 4. Create one valid request for bypass, peer/cross-company, and 3-layer dedup tests
        base_body = {
            "idempotency_key": "p1h3-dedup-001",
            "hub_tool_name": "reimbursement.claim.create_and_submit",
            "operation_key": "op-dedup-001",
            "payload": {"currency": "CNY", "lines": valid_lines},
        }
        first = client.post("/api/v1/requests", json=base_body, headers=auth_a)
        assert first.status_code == 200, first.text
        first_data = first.json()
        task_id = first_data["task_id"]
        request_id = first_data["request_id"]

        # Read-only token refused on cancel; write-only token refused on task/request read
        assert (
            client.post(
                f"/api/v1/tasks/{task_id}/cancel", headers=auth_read_only
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/v1/requests/{request_id}", headers=auth_write_only
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/v1/tasks/{task_id}/result", headers=auth_write_only
            ).status_code
            == 403
        )

        # 5. Direct bypass routes on /api/v1/ do not exist (404)
        assert (
            client.post(f"/api/v1/tasks/{task_id}/confirm", headers=auth_a).status_code
            == 404
        )
        assert (
            client.post(f"/api/v1/tasks/{task_id}/approve", headers=auth_a).status_code
            == 404
        )

        # 6. Hub Token attempting to sign on /decisions/ -> 403 agent_impersonation_forbidden
        imp = client.post(
            f"/decisions/tasks/{task_id}/confirm",
            headers={**auth_a, "Origin": HUB_ORIGIN},
        )
        assert imp.status_code == 403
        assert imp.headers.get("x-decision-reason") == "agent_impersonation_forbidden"

        # 7. Same-company non-participant peer refused (403) on request/task read/cancel/execute
        assert (
            client.get(f"/api/v1/requests/{request_id}", headers=auth_peer).status_code
            == 403
        )
        assert client.get(f"/api/v1/tasks/{task_id}", headers=auth_peer).status_code == 403
        assert (
            client.get(f"/api/v1/tasks/{task_id}/result", headers=auth_peer).status_code
            == 403
        )
        assert (
            client.post(f"/api/v1/tasks/{task_id}/cancel", headers=auth_peer).status_code
            == 403
        )
        assert (
            client.post(f"/api/v1/tasks/{task_id}/execute", headers=auth_peer).status_code
            == 403
        )

        # 8. Cross-company token cannot read, cancel, or execute Company A's request/task
        assert client.get(f"/api/v1/requests/{request_id}", headers=auth_b).status_code == 404
        assert client.get(f"/api/v1/tasks/{task_id}", headers=auth_b).status_code == 404
        assert client.get(f"/api/v1/tasks/{task_id}/result", headers=auth_b).status_code == 404
        assert client.post(f"/api/v1/tasks/{task_id}/cancel", headers=auth_b).status_code == 404
        assert client.post(f"/api/v1/tasks/{task_id}/execute", headers=auth_b).status_code == 404

        # 9. Three-layer dedup:
        # 9a. Exact replay -> 200 replayed=True, same task_id & operation_key
        replay = client.post("/api/v1/requests", json=base_body, headers=auth_a)
        assert replay.status_code == 200
        assert replay.json()["replayed"] is True
        assert replay.json()["task_id"] == task_id
        assert replay.json()["operation_key"] == first_data["operation_key"]

        # 9b. Same idempotency_key + different input -> 409 request_idempotency_conflict
        idem_conflict = client.post(
            "/api/v1/requests",
            json={
                **base_body,
                "payload": {
                    "currency": "CNY",
                    "lines": [{**valid_lines[0], "amount": "99.00"}],
                },
            },
            headers=auth_a,
        )
        assert idem_conflict.status_code == 409
        assert idem_conflict.json()["error"]["code"] == "request_idempotency_conflict"

        # 9c. New idempotency_key + same operation_key + different content -> 409 business_operation_conflict
        op_conflict = client.post(
            "/api/v1/requests",
            json={
                **base_body,
                "idempotency_key": "p1h3-dedup-002",
                "payload": {
                    "currency": "CNY",
                    "lines": [{**valid_lines[0], "amount": "75.00"}],
                },
            },
            headers=auth_a,
        )
        assert op_conflict.status_code == 409
        assert op_conflict.json()["error"]["code"] == "business_operation_conflict"

        # 9d. New idempotency_key + same operation_key + same content while in-flight -> 409 task_duplicate
        in_flight = client.post(
            "/api/v1/requests",
            json={
                **base_body,
                "idempotency_key": "p1h3-dedup-003",
            },
            headers=auth_a,
        )
        assert in_flight.status_code == 409
        assert in_flight.json()["error"]["code"] == "task_duplicate"

        # 10. B1 advisory task cannot be elevated into Hub execution (403 execution_mode_mismatch)
        publish_catalog_capabilities(
            session,
            company_id=world["co_a"].id,
            approver_employee_id=world["admin_a"].id,
            capabilities=("expense.read@1.0.0",),
        )
        req_gov = resolve_employee_principal(
            session, employee_id=world["requester_a"].id
        )
        b1_task = submit_task(
            session,
            requester=req_gov,
            idempotency_key="idem_b1_advisory_001",
            goal={
                "summary": "B1 advisory task",
                "completion_criteria": [
                    {
                        "criterion_id": "crit_b1_adv",
                        "type": "verifier_result",
                        "verifier": {
                            "verifier_id": "ver_b1_adv",
                            "version": "1.0.0",
                        },
                        "expected": "passed",
                        "evidence_ref": "evidence:b1:adv",
                    }
                ],
            },
            owner=req_gov,
            executor=req_gov,
            execution_mode="advisory",
            resource_scope={
                "scope_type": "self",
                "resource_ids": ["res_self_1"],
                "data_classifications": ["internal"],
                "exclude_resource_ids": [],
            },
            requested_capabilities=("expense.read@1.0.0",),
            payload={"currency": "CNY", "lines": valid_lines},
        )
        session.commit()
        assert b1_task.state == "queued"
        # Hub-origin boundary isolation: B1 advisory task hidden from list_hub_tasks
        # and refused on get/result/cancel/execute.
        listed_ids = {
            item["task_id"]
            for item in client.get("/api/v1/tasks", headers=auth_a).json()["tasks"]
        }
        assert b1_task.task_id not in listed_ids
        assert (
            client.get(f"/api/v1/tasks/{b1_task.task_id}", headers=auth_a).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/v1/tasks/{b1_task.task_id}/result", headers=auth_a
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/tasks/{b1_task.task_id}/cancel", headers=auth_a
            ).status_code
            == 403
        )
        elev = client.post(
            f"/api/v1/tasks/{b1_task.task_id}/execute", headers=auth_a
        )
        assert elev.status_code == 403
        assert elev.json()["error"]["code"] == "execution_mode_mismatch"

        # Non-Hub governed_resource_access task (simulating B2 Nextcloud task)
        # is also hidden from list_hub_tasks and refused on get/result/cancel/execute.
        b2_like_task = submit_task(
            session,
            requester=req_gov,
            idempotency_key="idem_b2_non_hub_001",
            goal={
                "summary": "B2 non-Hub task",
                "completion_criteria": [
                    {
                        "criterion_id": "crit_b2_nonhub",
                        "type": "verifier_result",
                        "verifier": {
                            "verifier_id": "ver_b2_nonhub",
                            "version": "1.0.0",
                        },
                        "expected": "passed",
                        "evidence_ref": "evidence:b2:nonhub",
                    }
                ],
            },
            owner=req_gov,
            executor=req_gov,
            execution_mode="governed_resource_access",
            resource_scope={
                "scope_type": "connector",
                "resource_ids": [],
                "connector_ids": [CONNECTOR_ID],
                "data_classifications": ["internal"],
                "exclude_resource_ids": [],
            },
            requested_capabilities=("reimbursement.claim.read@1.0.0",),
            payload={"claim_id": 1},
        )
        session.commit()
        listed_ids_2 = {
            item["task_id"]
            for item in client.get("/api/v1/tasks", headers=auth_a).json()["tasks"]
        }
        assert b2_like_task.task_id not in listed_ids_2
        for method, path in (
            ("GET", f"/api/v1/tasks/{b2_like_task.task_id}"),
            ("GET", f"/api/v1/tasks/{b2_like_task.task_id}/result"),
            ("POST", f"/api/v1/tasks/{b2_like_task.task_id}/cancel"),
            ("POST", f"/api/v1/tasks/{b2_like_task.task_id}/execute"),
        ):
            resp = client.request(method, path, headers=auth_a)
            assert resp.status_code == 403, (method, path, resp.text)
            assert resp.json()["error"]["code"] == "hub_origin_required"

        # 11. Cross-company category_id rejected by adapter without side effects
        cross_cat = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-cross-cat-001",
                "hub_tool_name": "reimbursement.claim.create_and_submit",
                "operation_key": "op-cross-cat-001",
                "payload": {
                    "currency": "CNY",
                    "lines": [
                        {
                            "expense_date": "2026-12-22",
                            "category_id": world["category_b"].id,
                            "description": "跨公司类目",
                            "amount": "20.00",
                        }
                    ],
                },
            },
            headers=auth_a,
        ).json()
        _confirm_on_decisions_page(
            hub_app,
            task_id=cross_cat["task_id"],
            decision_url=cross_cat["decision_url"],
            code="code_req",
        )
        _decide_approval_on_decisions_page(
            hub_app,
            task_id=cross_cat["task_id"],
            code="code_app",
            decision="approve",
        )
        cross_cat_exec = client.post(
            f"/api/v1/tasks/{cross_cat['task_id']}/execute", headers=auth_a
        )
        assert cross_cat_exec.status_code == 200
        assert cross_cat_exec.json()["state"] == "failed"
        assert (
            cross_cat_exec.json()["attempts"][0]["error_code"]
            == "category_not_available"
        )

        # 12. Real savepoint rollback: line 1 valid (create_claim + add_line succeed),
        #     line 2 fails inside expense_service.add_line (negative amount) ->
        #     zero ExpenseClaim, zero ExpenseLine, zero expense_claim.create audit rows.
        partial_fail = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-savepoint-rollback-001",
                "hub_tool_name": "reimbursement.claim.create_and_submit",
                "operation_key": "op-savepoint-rollback-001",
                "payload": {
                    "currency": "CNY",
                    "lines": [
                        {
                            "expense_date": "2026-12-22",
                            "category_id": world["category"].id,
                            "description": "有效明细一",
                            "amount": "60.00",
                        },
                        {
                            "expense_date": "2026-12-22",
                            "category_id": world["category"].id,
                            "description": "非法负金额明细二",
                            "amount": "-10.00",
                        },
                    ],
                },
            },
            headers=auth_a,
        ).json()
        _confirm_on_decisions_page(
            hub_app,
            task_id=partial_fail["task_id"],
            decision_url=partial_fail["decision_url"],
            code="code_req",
        )
        _decide_approval_on_decisions_page(
            hub_app,
            task_id=partial_fail["task_id"],
            code="code_app",
            decision="approve",
        )
        rb_exec = client.post(
            f"/api/v1/tasks/{partial_fail['task_id']}/execute", headers=auth_a
        )
        assert rb_exec.status_code == 200, rb_exec.text
        assert rb_exec.json()["state"] == "failed"
        assert (
            rb_exec.json()["attempts"][0]["error_code"] == "expense_validation_failed"
        )

        # 13. Revoked bound token refused on execute even with a fresh valid Hub token
        rev_tok = issue_token(
            session,
            principal=Principal(
                employee_id=world["admin_a"].id, company_id=world["co_a"].id
            ),
            employee_id=world["requester_a"].id,
            scopes=("hub.read", "hub.write"),
            ttl=3600,
        )
        session.commit()
        rev_sub = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-revoked-bound-001",
                "hub_tool_name": "reimbursement.claim.create_and_submit",
                "operation_key": "op-revoked-bound-001",
                "payload": {"currency": "CNY", "lines": valid_lines},
            },
            headers={"Authorization": f"Bearer {rev_tok.plaintext_token}"},
        ).json()
        _confirm_on_decisions_page(
            hub_app,
            task_id=rev_sub["task_id"],
            decision_url=rev_sub["decision_url"],
            code="code_req",
        )
        _decide_approval_on_decisions_page(
            hub_app,
            task_id=rev_sub["task_id"],
            code="code_app",
            decision="approve",
        )
        revoke_token(
            session,
            principal=Principal(
                employee_id=world["admin_a"].id, company_id=world["co_a"].id
            ),
            token_id=rev_tok.token_id,
            reason="security_test",
        )
        session.commit()
        rev_exec = client.post(
            f"/api/v1/tasks/{rev_sub['task_id']}/execute", headers=auth_a
        )
        assert rev_exec.status_code in {401, 403}

        # 14. Suspended service fail-closed on BOTH execute and new submit
        _confirm_on_decisions_page(
            hub_app,
            task_id=task_id,
            decision_url=first_data["decision_url"],
            code="code_req",
        )
        _decide_approval_on_decisions_page(
            hub_app,
            task_id=task_id,
            code="code_app",
            decision="approve",
        )
        suspend_service(
            session,
            world["service"].id,
            actor_id=world["admin_a"].id,
            reason="maintenance",
        )
        session.commit()

        exec_suspended = client.post(
            f"/api/v1/tasks/{task_id}/execute", headers=auth_a
        )
        assert exec_suspended.status_code in {403, 404}

        sub_suspended = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-after-suspend-001",
                "hub_tool_name": "reimbursement.claim.create_and_submit",
                "payload": {"currency": "CNY", "lines": valid_lines},
            },
            headers=auth_a,
        )
        assert sub_suspended.status_code in {403, 404}

    session.expire_all()
    assert list(session.scalars(select(ExpenseClaim)).all()) == []
    assert list(session.scalars(select(ExpenseLine)).all()) == []
    claim_create_audits = list(
        session.scalars(
            select(AuditEvent).where(AuditEvent.action == "expense_claim.create")
        ).all()
    )
    assert claim_create_audits == []


def test_p1h3_approver_unresolved_fails_closed(
    engine: Engine, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _unset_nextcloud_env(monkeypatch)
    world = _seed_reimbursement_world(session)
    # Deactivate all eligible company approvers so directory resolution returns None.
    world["approver_a"].status = "inactive"
    world["org"].finance.status = "inactive"
    world["org"].admin.status = "inactive"
    world["org"].auditor.status = "inactive"
    world["requester_a"].manager_id = None
    session.commit()

    clock = _FakeClock()
    hub_app = _make_hub_app(engine, clock)
    auth_a = {"Authorization": f"Bearer {world['req_tok'].plaintext_token}"}
    with TestClient(hub_app, base_url=HUB_BASE, follow_redirects=False) as client:
        res = client.post(
            "/api/v1/requests",
            json={
                "idempotency_key": "p1h3-no-approver-001",
                "hub_tool_name": "reimbursement.claim.create_and_submit",
                "payload": {
                    "currency": "CNY",
                    "lines": [
                        {
                            "expense_date": "2026-12-22",
                            "category_id": world["category"].id,
                            "description": "无审批人测试",
                            "amount": "30.00",
                        }
                    ],
                },
            },
            headers=auth_a,
        )
        assert res.status_code == 403, res.text
        assert res.json()["error"]["code"] == "approver_unresolved"
