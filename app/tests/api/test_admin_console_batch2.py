"""Integration tests for Admin Console V3 Batch 2 (Issue #212):
- Service & Capability catalog governance (fail-closed visibility, drift resume
  fail-closed verification, REMOVED UI guards, shared-service 409 guard)
- Requests, Plans, Online Handoffs, and Tasks (valid ORM/FK/CHECK fixtures,
  two-phase vs immediate cancel semantics, escalate eligibility, filter round-trip)
- Governance Console (Policies publish/rollback, Grants revoke + pagination >200,
  Decisions, Delegations revoke, Service Identities)
- RBAC fail-closed (403 + admin.deny) and security headers
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.admin_services import get_contract_observer, get_egress_resolver
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Employee
from app.dispatch.catalog.lifecycle import (
    detect_capability_drift,
    detect_service_drift,
    publish_service,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.catalog.service import register_capability, register_service
from app.governance import policies as gov_policies
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    GovernanceDelegation,
    GovernancePolicyVersion,
    ServiceIdentity,
    ServiceIdentityRole,
)
from app.governance.principal import resolve_employee_principal
from app.identity.models import EmployeeRole, Role
from app.plans.models import (
    ClarificationQuestion,
    HubRequest,
    OnlineHandoff,
    Plan,
    PlanStep,
    PlanStepTask,
)
from app.plans.service import (
    register_or_get_request,
    register_or_resolve_business_operation,
)
from app.tasks.models import Task, TaskEvent
from app.tests.api.conftest import TOKEN_ENV, World
from app.tests.dispatch.helpers import FakeResolver, default_egress_policy


class _FakeContractObserver:
    """Configurable test observer for trusted contract-hash observations."""

    def __init__(self) -> None:
        self.service_hashes: dict[int, str | None] = {}
        self.capability_hashes: dict[int, str | None] = {}

    def observe_service(
        self, session: Session, service: DispatchService
    ) -> str | None:
        del session
        return self.service_hashes.get(service.id)

    def observe_capability(
        self,
        session: Session,
        service: DispatchService,
        capability: DispatchCapability,
    ) -> str | None:
        del session, service
        return self.capability_hashes.get(capability.id)


_TEST_EGRESS_RESOLVER = FakeResolver()


@pytest.fixture(autouse=True)
def _cleanup_batch2_tables(engine: Engine, world: World) -> Iterator[None]:
    """Truncate tables with RESTRICT FKs or append-only triggers before ``world`` teardown."""
    yield
    with Session(engine) as session:
        session.execute(
            text(
                "TRUNCATE TABLE "
                "online_handoffs, step_outputs, plan_budget_ledger, "
                "plan_step_tasks, plan_steps, plans, clarification_questions, "
                "business_operation_tasks, business_operations, requests, "
                "task_events, task_attempts, task_leases, "
                "task_confirmations, tasks, "
                "execution_grants, governance_decisions, governance_delegations, "
                "governance_policy_versions, service_identity_roles, service_identities, "
                "dispatch_capability_companies, dispatch_capabilities, "
                "dispatch_service_companies, dispatch_services "
                "CASCADE"
            )
        )
        session.commit()


@pytest.fixture()
def admin_app(api_token: str, monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    monkeypatch.setenv(TOKEN_ENV, api_token)
    from app.api.app import create_app

    app = create_app()
    app.dependency_overrides[get_egress_resolver] = lambda: _TEST_EGRESS_RESOLVER
    return app


@pytest.fixture()
def admin_client(admin_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(
        admin_app, base_url="http://127.0.0.1:8000", follow_redirects=False
    ) as test_client:
        yield test_client


def _login(
    client: TestClient, employee_no: str, *, token: str = "w1-11-test-internal-token"
) -> None:
    resp = client.post(
        "/admin/login", data={"token": token, "employee_no": employee_no}
    )
    assert resp.status_code == 303, resp.text


def _create_second_company(engine: Engine) -> tuple[int, int, str]:
    with Session(engine) as session:
        other_company = Company(name="Batch2 Other Corp", status="active")
        session.add(other_company)
        session.flush()
        other_admin = Employee(
            company_id=other_company.id,
            employee_no="B2-OTHER-ADM",
            status="active",
        )
        session.add(other_admin)
        session.flush()
        sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
        assert sysadmin_role is not None
        session.add(
            EmployeeRole(employee_id=other_admin.id, role_id=sysadmin_role.id)
        )
        session.commit()
        return other_company.id, other_admin.id, other_admin.employee_no


def _sample_service_decl(service_key: str) -> dict[str, object]:
    return {
        "service_key": service_key,
        "name": f"Service {service_key}",
        "transport_protocol": "https",
        "endpoint_url": "https://api.example.com/v1",
        "auth_mode": "oauth2_client_credentials",
        "driver_kind": "http_template",
        "egress_policy": default_egress_policy(),
    }


def _sample_capability_decl() -> dict[str, object]:
    return {
        "input_schema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        },
        "output_schema": {
            "type": "object",
            "properties": {"ok": {"type": "boolean"}},
        },
        "request_template": {"method": "POST", "path": "/v1/run"},
        "response_size_limit": {"max_bytes": 65536},
        "risk": {"level": "low", "side_effects": []},
        "required_permissions": ["identity/manage/company"],
        "confirmation_policy": "none",
        "timeout": {"seconds": 30},
        "budget": {"max_calls": 5},
        "hooks": {
            "idempotency": {"strategy": "key"},
            "reconciliation": {"strategy": "poll"},
            "verification": {"strategy": "status_code"},
        },
        "direct_bypass_risk": {
            "declared": False,
            "description": "none",
        },
    }


def _sample_policy_doc(policy_set_id: str, version: str) -> dict[str, object]:
    return {
        "policy_set_id": policy_set_id,
        "version": version,
        "default_effect": "deny",
        "hard_denies": [],
        "rules": [
            {
                "rule_id": "allow_read_rule",
                "capability": "demo.read@1.0.0",
                "effect": "allow",
                "reason_code": "policy_allowed",
                "allowed_scope_types": ["self"],
            }
        ],
    }


# --- 1. RBAC fail-closed, navigation & security headers ----------------------


def test_batch2_rbac_navigation_and_security_headers(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)
    dash = admin_client.get("/admin")
    assert dash.status_code == 200
    for href in (
        "/admin/services",
        "/admin/requests",
        "/admin/tasks",
        "/admin/governance-console",
    ):
        assert href in dash.text
        page = admin_client.get(href)
        assert page.status_code == 200, href
        assert page.headers.get("cache-control") == "no-store, max-age=0"
        assert page.headers.get("pragma") == "no-cache"
        assert page.headers.get("referrer-policy") == "no-referrer"

    # Ordinary employee is denied with 403 + admin.deny audit event
    admin_client.cookies.clear()
    _login(admin_client, world.claimant.employee_no)
    for path in (
        "/admin/services",
        "/admin/requests",
        "/admin/tasks",
        "/admin/governance-console",
    ):
        denied = admin_client.get(path)
        assert denied.status_code == 403, path
        assert "无权限" in denied.text

    with Session(engine) as session:
        denies = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "admin.deny",
                AuditEvent.actor_id == world.claimant.id,
            )
        ).all()
        assert len(denies) >= 4


# --- 2. Service & Capability Governance, Drift Fail-Closed & Shared Guard ----


def test_service_and_capability_lifecycle_drift_and_isolation(
    admin_app: FastAPI, admin_client: TestClient, engine: Engine, world: World
) -> None:
    other_co_id, _other_adm_id, other_adm_no = _create_second_company(engine)

    with Session(engine) as session:
        svc = register_service(
            session,
            _sample_service_decl("b2.billing"),
            actor_id=world.sysadmin.id,
        )
        cap = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id="b2.billing.ping",
            tool_contract_version="1.0.0",
            declaration=_sample_capability_decl(),
            actor_id=world.sysadmin.id,
        )
        retired_svc = register_service(
            session,
            _sample_service_decl("b2.retired"),
            actor_id=world.sysadmin.id,
        )
        session.commit()
        svc_id = svc.id
        cap_id = cap.id
        retired_svc_id = retired_svc.id

    # Company 2 cannot see or mutate Company 1's unbound registered service (404)
    _login(admin_client, other_adm_no)
    other_list = admin_client.get("/admin/services")
    assert other_list.status_code == 200
    assert "b2.billing" not in other_list.text
    assert admin_client.get(f"/admin/services/{svc_id}").status_code == 404
    assert admin_client.post(f"/admin/services/{svc_id}/verify").status_code == 404

    # Company 1 searches REGISTERED service by service_key (name is populated at verify)
    admin_client.cookies.clear()
    _login(admin_client, world.sysadmin.employee_no)
    reg_lst = admin_client.get(
        "/admin/services", params={"status": "REGISTERED", "q": "b2.billing"}
    )
    assert reg_lst.status_code == 200
    assert "b2.billing" in reg_lst.text
    assert f"/admin/services/{svc_id}?status=REGISTERED&amp;q=b2.billing" in reg_lst.text

    # While parent service is REGISTERED, capability Verify button is gated with hint
    reg_det = admin_client.get(f"/admin/services/{svc_id}")
    assert reg_det.status_code == 200
    assert "需先校验所属服务" in reg_det.text
    assert f"/admin/services/{svc_id}/capabilities/{cap_id}/verify" not in reg_det.text

    verify_resp = admin_client.post(
        f"/admin/services/{svc_id}/verify",
        data={"return_status": "REGISTERED", "return_q": "b2.billing"},
    )
    assert verify_resp.status_code == 303
    assert verify_resp.headers["location"] == (
        f"/admin/services/{svc_id}?notice=verify&status=REGISTERED&q=b2.billing"
    )

    # After verify, name is populated -> test space-containing q filter round-trip
    verified_lst = admin_client.get(
        "/admin/services", params={"status": "VERIFIED", "q": "Service b2.billing"}
    )
    assert verified_lst.status_code == 200
    assert "b2.billing" in verified_lst.text
    assert (
        f"/admin/services/{svc_id}?status=VERIFIED&amp;q=Service+b2.billing"
        in verified_lst.text
    )

    # Parent is VERIFIED -> capability Verify is now available; after cap verify, Publish is gated
    assert (
        admin_client.post(
            f"/admin/services/{svc_id}/capabilities/{cap_id}/verify"
        ).status_code
        == 303
    )
    pre_pub_det = admin_client.get(f"/admin/services/{svc_id}")
    assert pre_pub_det.status_code == 200
    assert "需先发布所属服务" in pre_pub_det.text
    assert f"/admin/services/{svc_id}/capabilities/{cap_id}/publish" not in pre_pub_det.text

    pub_resp = admin_client.post(
        f"/admin/services/{svc_id}/publish",
        data={"return_status": "VERIFIED", "return_q": "Service b2.billing"},
    )
    assert pub_resp.status_code == 303
    assert pub_resp.headers["location"] == (
        f"/admin/services/{svc_id}?notice=publish&status=VERIFIED&q=Service+b2.billing"
    )
    assert (
        admin_client.post(
            f"/admin/services/{svc_id}/health",
            data={"health_status": "degraded", "reason": "high_latency"},
        ).status_code
        == 303
    )
    assert (
        admin_client.post(
            f"/admin/services/{svc_id}/health",
            data={"health_status": "invalid_status"},
        ).status_code
        == 422
    )
    assert (
        admin_client.post(
            f"/admin/services/{svc_id}/capabilities/{cap_id}/publish"
        ).status_code
        == 303
    )

    # --- High 1: Service contract drift -> fail-closed resume ---
    drifted_svc_hash = "e" * 64
    with Session(engine) as session:
        locked_svc_row = session.get(DispatchService, svc_id)
        assert locked_svc_row is not None and locked_svc_row.contract_hash is not None
        locked_svc_hash = locked_svc_row.contract_hash
        detect_service_drift(
            session, svc_id, observed_contract_hash=drifted_svc_hash
        )
        session.commit()

    drift_detail = admin_client.get(f"/admin/services/{svc_id}")
    assert drift_detail.status_code == 200
    assert "contract_drift" in drift_detail.text
    assert drifted_svc_hash in drift_detail.text
    assert 'name="observed_contract_hash"' not in drift_detail.text

    # (a) Default NullContractObserver -> 409 even if caller posts a forged form hash
    res_missing = admin_client.post(
        f"/admin/services/{svc_id}/resume",
        data={"observed_contract_hash": locked_svc_hash},
    )
    assert res_missing.status_code == 409
    with Session(engine) as session:
        s_row = session.get(DispatchService, svc_id)
        assert s_row is not None and s_row.lifecycle_status == "SUSPENDED"
        assert (
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "dispatch.service.resumed",
                    AuditEvent.resource_id == "b2.billing",
                )
            ).all()
            == []
        )

    # (b) Observer reports drifted hash -> 409, stays SUSPENDED, no resumed audit
    fake_observer = _FakeContractObserver()
    fake_observer.service_hashes[svc_id] = drifted_svc_hash
    admin_app.dependency_overrides[get_contract_observer] = lambda: fake_observer

    res_mismatch = admin_client.post(f"/admin/services/{svc_id}/resume")
    assert res_mismatch.status_code == 409
    with Session(engine) as session:
        s_row = session.get(DispatchService, svc_id)
        assert s_row is not None and s_row.lifecycle_status == "SUSPENDED"
        assert (
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "dispatch.service.resumed",
                    AuditEvent.resource_id == "b2.billing",
                )
            ).all()
            == []
        )

    # (c) Observer reports restored locked hash -> 303, PUBLISHED, drift cleared + audit
    fake_observer.service_hashes[svc_id] = locked_svc_hash
    res_ok = admin_client.post(f"/admin/services/{svc_id}/resume")
    assert res_ok.status_code == 303
    with Session(engine) as session:
        s_row = session.get(DispatchService, svc_id)
        assert s_row is not None
        assert s_row.lifecycle_status == "PUBLISHED"
        assert s_row.observed_contract_hash is None
        assert s_row.suspension_reason is None
        resumed_evts = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "dispatch.service.resumed",
                AuditEvent.resource_id == "b2.billing",
            )
        ).all()
        assert len(resumed_evts) == 1
        assert resumed_evts[0].details["observed_contract_hash"] == locked_svc_hash

    # --- High 1: Capability contract drift -> fail-closed resume ---
    drifted_cap_hash = "f" * 64
    with Session(engine) as session:
        locked_cap_row = session.get(DispatchCapability, cap_id)
        assert (
            locked_cap_row is not None and locked_cap_row.tool_contract_hash is not None
        )
        locked_cap_hash = locked_cap_row.tool_contract_hash
        detect_capability_drift(
            session, cap_id, observed_contract_hash=drifted_cap_hash
        )
        detect_service_drift(
            session, svc_id, observed_contract_hash=drifted_svc_hash
        )
        session.commit()

    # L1: While parent service is SUSPENDED, capability Resume button is gated with hint
    both_susp = admin_client.get(f"/admin/services/{svc_id}")
    assert both_susp.status_code == 200
    assert "需先恢复所属服务" in both_susp.text
    assert f"/admin/services/{svc_id}/capabilities/{cap_id}/resume" not in both_susp.text

    # Restore parent service via trusted observer -> capability Resume form reappears
    fake_observer.service_hashes[svc_id] = locked_svc_hash
    assert admin_client.post(f"/admin/services/{svc_id}/resume").status_code == 303
    parent_restored_det = admin_client.get(f"/admin/services/{svc_id}")
    assert parent_restored_det.status_code == 200
    assert "需先恢复所属服务" not in parent_restored_det.text
    assert f"/admin/services/{svc_id}/capabilities/{cap_id}/resume" in parent_restored_det.text

    # (a) Missing observation -> 409
    fake_observer.capability_hashes[cap_id] = None
    assert (
        admin_client.post(
            f"/admin/services/{svc_id}/capabilities/{cap_id}/resume",
            data={"observed_contract_hash": locked_cap_hash},
        ).status_code
        == 409
    )
    # (b) Mismatched observation -> 409
    fake_observer.capability_hashes[cap_id] = drifted_cap_hash
    assert (
        admin_client.post(
            f"/admin/services/{svc_id}/capabilities/{cap_id}/resume"
        ).status_code
        == 409
    )
    with Session(engine) as session:
        c_row = session.get(DispatchCapability, cap_id)
        assert c_row is not None and c_row.lifecycle_status == "SUSPENDED"
        assert (
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "dispatch.capability.resumed",
                )
            ).all()
            == []
        )

    # (c) Restored observation -> 303 + audit
    fake_observer.capability_hashes[cap_id] = locked_cap_hash
    assert (
        admin_client.post(
            f"/admin/services/{svc_id}/capabilities/{cap_id}/resume"
        ).status_code
        == 303
    )
    with Session(engine) as session:
        c_row = session.get(DispatchCapability, cap_id)
        assert c_row is not None
        assert c_row.lifecycle_status == "PUBLISHED"
        assert c_row.observed_contract_hash is None
        cap_resumed = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "dispatch.capability.resumed",
            )
        ).all()
        assert len(cap_resumed) == 1
        assert cap_resumed[0].details["observed_contract_hash"] == locked_cap_hash

    # Remove capability -> REMOVED
    assert (
        admin_client.post(
            f"/admin/services/{svc_id}/capabilities/{cap_id}/remove"
        ).status_code
        == 303
    )

    # REMOVED service hides health update form
    assert (
        admin_client.post(f"/admin/services/{retired_svc_id}/remove").status_code == 303
    )
    retired_det = admin_client.get(f"/admin/services/{retired_svc_id}")
    assert retired_det.status_code == 200
    assert f"/admin/services/{retired_svc_id}/health" not in retired_det.text

    with Session(engine) as session:
        refreshed_svc = session.get(DispatchService, svc_id)
        refreshed_cap = session.get(DispatchCapability, cap_id)
        assert refreshed_svc is not None
        assert refreshed_svc.lifecycle_status == "PUBLISHED"
        assert refreshed_svc.health_status == "degraded"
        assert refreshed_cap is not None
        assert refreshed_cap.lifecycle_status == "REMOVED"

        # Bind service to Company 2 as well -> now it's a multi-company shared service
        session.add(
            DispatchServiceCompany(service_id=svc_id, company_id=other_co_id)
        )
        session.commit()

    # Single-company admin must be blocked (409) from mutating a shared service
    shared_suspend = admin_client.post(
        f"/admin/services/{svc_id}/suspend", data={"reason": "attempt"}
    )
    assert shared_suspend.status_code == 409
    assert "多组织共享服务" in shared_suspend.text

    with Session(engine) as session:
        refreshed_svc = session.get(DispatchService, svc_id)
        assert refreshed_svc is not None
        assert refreshed_svc.lifecycle_status == "PUBLISHED"


# --- 3. Requests, Plans & Online Handoffs ------------------------------------


def test_requests_plans_and_handoffs_isolation(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _other_co_id, other_adm_id, other_adm_no = _create_second_company(engine)
    now = datetime.now(UTC)
    plan_sha = "sha256:" + "b" * 64
    intent_sha = "sha256:" + "d" * 64
    task_sha = "sha256:" + "e" * 64
    with Session(engine) as session:
        requester_prin = resolve_employee_principal(
            session, world.claimant.id
        ).principal_id
        svc = register_service(
            session,
            _sample_service_decl("b2.ops"),
            actor_id=world.sysadmin.id,
        )
        svc = verify_service(
            session,
            svc.id,
            actor_id=world.sysadmin.id,
            resolver=_TEST_EGRESS_RESOLVER,
        )
        assert svc.contract_hash is not None
        svc = publish_service(
            session,
            svc.id,
            approver_employee_id=world.sysadmin.id,
            company_ids=[world.company.id],
            expected_contract_hash=svc.contract_hash,
        )
        cap_preview = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id="b2.ops.write.preview",
            tool_contract_version="1.0.0",
            declaration=_sample_capability_decl(),
            actor_id=world.sysadmin.id,
        )
        cap_preview = verify_capability(
            session,
            cap_preview.id,
            actor_id=world.sysadmin.id,
            resolver=_TEST_EGRESS_RESOLVER,
        )
        cap_write = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id="b2.ops.write",
            tool_contract_version="1.0.0",
            declaration=_sample_capability_decl(),
            actor_id=world.sysadmin.id,
        )
        cap_write = verify_capability(
            session,
            cap_write.id,
            actor_id=world.sysadmin.id,
            resolver=_TEST_EGRESS_RESOLVER,
        )
        assert cap_preview.tool_contract_hash is not None
        assert cap_write.tool_contract_hash is not None

        req_reg = register_or_get_request(
            session,
            company_id=world.company.id,
            requester_principal_id=requester_prin,
            requester_employee_id=world.claimant.id,
            source="nextcloud_talk",
            idempotency_key="idem_b2_req_001",
            normalized_input={"action": "b2.ops.write", "id": "1"},
            now=now,
        )
        req = req_reg.request
        req.status = "in_progress"
        session.flush()

        op_res = register_or_resolve_business_operation(
            session,
            company_id=world.company.id,
            service_id=svc.id,
            business_domain="ops",
            action="b2.ops.write",
            business_content={"id": "1"},
            natural_id="nat_b2_op_001",
            first_request_id=req.id,
            now=now,
        )
        op = op_res.operation

        plan = Plan(
            plan_id="plan_b2_test_001",
            company_id=world.company.id,
            request_id=req.id,
            revision=1,
            input_revision=req.input_revision,
            plan_hash=plan_sha,
            canonical_plan={"steps": 2},
            requester_principal_id=requester_prin,
            requester_employee_id=world.claimant.id,
            owner_principal_id=requester_prin,
            owner_employee_id=world.claimant.id,
            budget_max_steps=5,
            budget_max_calls=10,
            budget_max_runtime_seconds=300,
            step_count=2,
            revision_state="active",
            status="running",
            activated_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(plan)
        session.flush()

        preview_step = PlanStep(
            plan_row_id=plan.id,
            company_id=world.company.id,
            request_id=req.id,
            plan_id=plan.plan_id,
            revision=1,
            step_id="step_preview",
            step_order=0,
            action_id="b2.ops.write",
            call_role="preview",
            service_id=svc.id,
            capability_id=cap_preview.id,
            service_key=svc.service_key,
            tool_contract_id=cap_preview.tool_contract_id,
            tool_contract_version=cap_preview.tool_contract_version,
            tool_contract_hash=cap_preview.tool_contract_hash,
            operation_id=op.id,
            operation_key=op.operation_key,
            operation_fingerprint=op.operation_fingerprint,
            depends_on=[],
            resource_scope={"scope_type": "self"},
            argument_template={"id": "1"},
            allowed_input_fields=[],
            allowed_output_fields=[],
            completion_condition={"criterion": "verified"},
            estimated_calls=1,
            timeout_seconds=30,
            created_at=now,
        )
        write_step = PlanStep(
            plan_row_id=plan.id,
            company_id=world.company.id,
            request_id=req.id,
            plan_id=plan.plan_id,
            revision=1,
            step_id="step_write",
            step_order=1,
            action_id="b2.ops.write",
            call_role="primary_write",
            service_id=svc.id,
            capability_id=cap_write.id,
            service_key=svc.service_key,
            tool_contract_id=cap_write.tool_contract_id,
            tool_contract_version=cap_write.tool_contract_version,
            tool_contract_hash=cap_write.tool_contract_hash,
            operation_id=op.id,
            operation_key=op.operation_key,
            operation_fingerprint=op.operation_fingerprint,
            depends_on=["step_preview"],
            resource_scope={"scope_type": "self"},
            argument_template={"id": "1"},
            allowed_input_fields=[],
            allowed_output_fields=[],
            completion_condition={"criterion": "verified"},
            estimated_calls=1,
            timeout_seconds=30,
            created_at=now,
        )
        session.add_all([preview_step, write_step])
        session.flush()

        step_task = Task(
            company_id=world.company.id,
            task_id="task_b2_handoff_01",
            idempotency_key="idem_b2_handoff_01",
            request_hash=task_sha,
            correlation_id="corr_b2_handoff_01",
            requester_principal_id=requester_prin,
            requester_employee_id=world.claimant.id,
            owner_principal_id=requester_prin,
            owner_employee_id=world.claimant.id,
            owner_account_status="active",
            summary="Batch2 handoff step task",
            state="queued",
            state_revision=1,
            attempt=0,
            record_completeness="complete",
        )
        session.add(step_task)
        session.flush()

        session.add(
            PlanStepTask(
                company_id=world.company.id,
                request_id=req.id,
                plan_row_id=plan.id,
                plan_id=plan.plan_id,
                revision=1,
                step_row_id=write_step.id,
                step_id=write_step.step_id,
                task_id=step_task.task_id,
                call_role="primary_write",
                binding_status="active",
            )
        )
        session.add(
            ClarificationQuestion(
                question_id="clarq_b2_test_01",
                company_id=world.company.id,
                request_id=req.id,
                requester_principal_id=requester_prin,
                requester_employee_id=world.claimant.id,
                scope="plan",
                plan_revision=1,
                step_id=write_step.step_id,
                prompt="请确认目标日期",
                field_schema={"target_date": {"type": "string"}},
                allowed_fields=["target_date"],
                status="pending",
                issued_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        session.add(
            OnlineHandoff(
                handoff_id="hof_b2_test_001",
                status="PENDING",
                company_id=world.company.id,
                request_id=req.id,
                plan_row_id=plan.id,
                step_row_id=write_step.id,
                preview_step_row_id=preview_step.id,
                employee_id=world.claimant.id,
                operation_id=op.id,
                plan_id=plan.plan_id,
                revision=1,
                step_id=write_step.step_id,
                requester_principal_id=requester_prin,
                tool_name="b2.ops.write",
                object_version="v1",
                intent_hash=intent_sha,
                evidence_refs=[],
                created_at=now,
                expires_at=now + timedelta(minutes=15),
                updated_at=now,
            )
        )
        session.commit()
        req_id_str = req.request_id

    _login(admin_client, world.sysadmin.employee_no)
    lst = admin_client.get(
        "/admin/requests", params={"status": "in_progress", "q": "nextcloud_talk"}
    )
    assert lst.status_code == 200
    assert req_id_str in lst.text
    assert (
        f"/admin/requests/{req_id_str}?status=in_progress&amp;q=nextcloud_talk"
        in lst.text
    )

    det = admin_client.get(
        f"/admin/requests/{req_id_str}",
        params={"status": "in_progress", "q": "nextcloud_talk"},
    )
    assert det.status_code == 200
    assert "plan_b2_test_001" in det.text
    assert "hof_b2_test_001" in det.text
    assert "clarq_b2_test_01" in det.text
    assert "task_b2_handoff_01" in det.text
    assert "/admin/requests?status=in_progress&amp;q=nextcloud_talk" in det.text

    # Scoped requester employee check: list and detail agree and never leak cross-company employee
    with Session(engine) as session:
        session.add(
            HubRequest(
                request_id="req_b2_mismatch_01",
                company_id=world.company.id,
                requester_principal_id=requester_prin,
                requester_employee_id=other_adm_id,
                source="nextcloud_talk",
                idempotency_key="idem_b2_mismatch_01",
                input_hash="a" * 64,
                normalized_input={"action": "b2.ops.write"},
                status="accepted",
            )
        )
        session.commit()
    mismatch_lst = admin_client.get("/admin/requests", params={"q": "req_b2_mismatch_01"})
    mismatch_det = admin_client.get("/admin/requests/req_b2_mismatch_01")
    assert mismatch_lst.status_code == 200 and mismatch_det.status_code == 200
    assert "（已删除）" in mismatch_lst.text and "（已删除）" in mismatch_det.text
    assert other_adm_no not in mismatch_lst.text and other_adm_no not in mismatch_det.text

    # Cross-company admin gets 404 and does not see Company 1's request
    admin_client.cookies.clear()
    _login(admin_client, other_adm_no)
    other_lst = admin_client.get("/admin/requests")
    assert other_lst.status_code == 200
    assert req_id_str not in other_lst.text
    assert admin_client.get(f"/admin/requests/{req_id_str}").status_code == 404


# --- 4. Tasks Execution, Cancel (Two-Phase vs Immediate), Escalate -----------


def test_tasks_cancel_escalate_and_isolation(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _other_co_id, _other_adm_id, other_adm_no = _create_second_company(engine)
    sha = "sha256:" + "c" * 64

    with Session(engine) as session:
        prin = resolve_employee_principal(
            session, world.claimant.id
        ).principal_id
        t_queued = Task(
            company_id=world.company.id,
            task_id="task_b2_queued_01",
            idempotency_key="idem_b2_queued_01",
            request_hash=sha,
            correlation_id="corr_b2_queued_01",
            requester_principal_id=prin,
            requester_employee_id=world.claimant.id,
            owner_principal_id=prin,
            owner_employee_id=world.claimant.id,
            owner_account_status="active",
            summary="Batch2 alpha beta queued task",
            state="queued",
            state_revision=1,
            attempt=0,
            record_completeness="complete",
        )
        t_await = Task(
            company_id=world.company.id,
            task_id="task_b2_await_01",
            idempotency_key="idem_b2_await_01",
            request_hash=sha,
            correlation_id="corr_b2_await_01",
            requester_principal_id=prin,
            requester_employee_id=world.claimant.id,
            owner_principal_id=prin,
            owner_employee_id=world.claimant.id,
            owner_account_status="active",
            summary="Batch2 awaiting confirmation task",
            state="awaiting_confirmation",
            state_revision=1,
            attempt=0,
            record_completeness="complete",
        )
        t_esc = Task(
            company_id=world.company.id,
            task_id="task_b2_escalate_01",
            idempotency_key="idem_b2_escalate_01",
            request_hash=sha,
            correlation_id="corr_b2_escalate_01",
            requester_principal_id=prin,
            requester_employee_id=world.claimant.id,
            owner_principal_id=prin,
            owner_employee_id=world.claimant.id,
            owner_account_status="active",
            summary="Batch2 escalate test task",
            state="queued",
            state_revision=1,
            attempt=0,
            record_completeness="complete",
        )
        t_failed = Task(
            company_id=world.company.id,
            task_id="task_b2_failed_01",
            idempotency_key="idem_b2_failed_01",
            request_hash=sha,
            correlation_id="corr_b2_failed_01",
            requester_principal_id=prin,
            requester_employee_id=world.claimant.id,
            owner_principal_id=prin,
            owner_employee_id=world.claimant.id,
            owner_account_status="active",
            summary="Batch2 failed task",
            state="failed",
            state_revision=2,
            attempt=1,
            stop_confirmed=True,
            record_completeness="complete",
        )
        t_online_run = Task(
            company_id=world.company.id,
            task_id="task_b2_online_run_01",
            idempotency_key="idem_b2_online_run_01",
            request_hash=sha,
            correlation_id="corr_b2_online_run_01",
            requester_principal_id=prin,
            requester_employee_id=world.claimant.id,
            owner_principal_id=prin,
            owner_employee_id=world.claimant.id,
            owner_account_status="active",
            summary="Batch2 online managed running task",
            dispatch_mode="online",
            execution_mode="managed_execution",
            runtime_task_id="rtask_b2_online_01",
            state="running",
            state_revision=3,
            attempt=1,
            record_completeness="complete",
        )
        session.add_all([t_queued, t_await, t_esc, t_failed, t_online_run])
        session.flush()
        session.add(
            TaskEvent(
                task_id=t_queued.task_id,
                event_id="evt_b2_queued_01",
                event_type="task.queued",
                sequence=1,
                from_state="evaluated",
                to_state="queued",
                actor_principal_id=prin,
                payload={},
            )
        )
        session.commit()

    # Cross-company admin gets 404 on detail, cancel, and escalate
    _login(admin_client, other_adm_no)
    assert admin_client.get("/admin/tasks/task_b2_queued_01").status_code == 404
    assert admin_client.post("/admin/tasks/task_b2_queued_01/cancel").status_code == 404
    assert (
        admin_client.post(
            "/admin/tasks/task_b2_escalate_01/escalate",
            data={"reason_code": "attack"},
        ).status_code
        == 404
    )

    # Company 1 admin filters tasks with spaces in q and checks detail link preservation
    admin_client.cookies.clear()
    _login(admin_client, world.sysadmin.employee_no)
    lst = admin_client.get(
        "/admin/tasks", params={"state": "queued", "q": "alpha beta"}
    )
    assert lst.status_code == 200
    assert "task_b2_queued_01" in lst.text
    assert "task_b2_escalate_01" not in lst.text
    assert (
        "/admin/tasks/task_b2_queued_01?state=queued&amp;q=alpha+beta" in lst.text
    )

    det = admin_client.get("/admin/tasks/task_b2_queued_01")
    assert det.status_code == 200
    assert "evt_b2_queued_01" in det.text

    # Medium 1: cancelling a queued task transitions to cancel_requested (two-phase)
    res_cancel_queued = admin_client.post(
        "/admin/tasks/task_b2_queued_01/cancel",
        data={
            "expected_revision": "1",
            "return_state": "queued",
            "return_q": "alpha beta",
        },
    )
    assert res_cancel_queued.status_code == 303
    assert res_cancel_queued.headers["location"] == (
        "/admin/tasks/task_b2_queued_01?notice=cancel_requested&state=queued&q=alpha+beta"
    )
    after_queued = admin_client.get(res_cancel_queued.headers["location"])
    assert after_queued.status_code == 200
    assert "已提交取消请求" in after_queued.text
    assert "任务已直接取消" not in after_queued.text
    assert "/admin/tasks/task_b2_queued_01/cancel" not in after_queued.text

    # Blank revision -> 422, stale revision -> 409 (task unchanged) on cancel
    assert (
        admin_client.post(
            "/admin/tasks/task_b2_await_01/cancel", data={"expected_revision": ""}
        ).status_code
        == 422
    )
    assert (
        admin_client.post(
            "/admin/tasks/task_b2_await_01/cancel", data={"expected_revision": "99"}
        ).status_code
        == 409
    )

    # Medium 1: cancelling an awaiting_confirmation task transitions immediately to cancelled
    res_cancel_await = admin_client.post(
        "/admin/tasks/task_b2_await_01/cancel", data={"expected_revision": "1"}
    )
    assert res_cancel_await.status_code == 303
    assert res_cancel_await.headers["location"] == (
        "/admin/tasks/task_b2_await_01?notice=cancelled"
    )
    after_await = admin_client.get(res_cancel_await.headers["location"])
    assert after_await.status_code == 200
    assert "任务已直接取消" in after_await.text

    # Blank revision -> 422, stale revision -> 409 on escalate
    assert (
        admin_client.post(
            "/admin/tasks/task_b2_escalate_01/escalate",
            data={"reason_code": "ops_review", "expected_revision": ""},
        ).status_code
        == 422
    )
    assert (
        admin_client.post(
            "/admin/tasks/task_b2_escalate_01/escalate",
            data={"reason_code": "ops_review", "expected_revision": "99"},
        ).status_code
        == 409
    )

    # Escalate queued task -> needs_human; both escalate and cancel forms hidden on needs_human
    res_esc = admin_client.post(
        "/admin/tasks/task_b2_escalate_01/escalate",
        data={"reason_code": "ops_review", "expected_revision": "1"},
    )
    assert res_esc.status_code == 303
    after_esc = admin_client.get(res_esc.headers["location"])
    assert after_esc.status_code == 200
    assert "/admin/tasks/task_b2_escalate_01/escalate" not in after_esc.text
    assert "/admin/tasks/task_b2_escalate_01/cancel" not in after_esc.text

    # Failed task hides both cancel and escalate; online managed running task hides escalate
    failed_det = admin_client.get("/admin/tasks/task_b2_failed_01")
    assert failed_det.status_code == 200
    assert "/admin/tasks/task_b2_failed_01/cancel" not in failed_det.text
    assert "/admin/tasks/task_b2_failed_01/escalate" not in failed_det.text

    online_det = admin_client.get("/admin/tasks/task_b2_online_run_01")
    assert online_det.status_code == 200
    assert "/admin/tasks/task_b2_online_run_01/cancel" in online_det.text
    assert "/admin/tasks/task_b2_online_run_01/escalate" not in online_det.text

    with Session(engine) as session:
        tq = session.scalar(select(Task).where(Task.task_id == "task_b2_queued_01"))
        ta = session.scalar(select(Task).where(Task.task_id == "task_b2_await_01"))
        te = session.scalar(select(Task).where(Task.task_id == "task_b2_escalate_01"))
        assert tq is not None and tq.state == "cancel_requested"
        assert tq.stop_confirmed is False
        cancel_req_evts = session.scalars(
            select(TaskEvent).where(
                TaskEvent.task_id == "task_b2_queued_01",
                TaskEvent.event_type == "task.cancel_requested",
            )
        ).all()
        assert len(cancel_req_evts) == 1
        assert ta is not None and ta.state == "cancelled"
        assert ta.stop_confirmed is True
        assert te is not None and te.state == "needs_human"


# --- 5. Governance Console: Policies, Grants (>200 Pagination), Delegations --


def test_governance_console_policies_grants_delegations_and_isolation(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _other_co_id, _other_adm_id, other_adm_no = _create_second_company(engine)
    now = datetime.now(UTC)
    sha = "sha256:" + "d" * 64

    with Session(engine) as session:
        gov_admin = resolve_employee_principal(
            session, world.sysadmin.id, identity_assurance="verified_session"
        )
        pol_v1 = gov_policies.create_draft(
            session, _sample_policy_doc("polset_b2_demo", "1.0.0"), principal=gov_admin
        )
        gov_policies.publish(session, pol_v1.id, principal=gov_admin)
        pol_v2 = gov_policies.create_draft(
            session, _sample_policy_doc("polset_b2_demo", "1.1.0"), principal=gov_admin
        )

        dec = GovernanceDecisionRecord(
            company_id=world.company.id,
            decision_id="gdec_b2_console_01",
            decision_revision=1,
            decision_hash=sha,
            decision_purpose="initial_execution",
            correlation_id="corr_b2_console_01",
            task_id="task_b2_console_01",
            task_revision=1,
            principal_type="person",
            principal_id=f"prin_emp_{world.claimant.id}",
            decision_type="allow",
            reason_codes=["policy_allowed"],
            policy_set_id="polset_b2_demo",
            policy_version="1.0.0",
            constraints={},
            document={},
            request_hash=sha,
            evaluated_at=now,
            expires_at=now + timedelta(hours=1),
        )
        dec2 = GovernanceDecisionRecord(
            company_id=world.company.id,
            decision_id="gdec_b2_console_02",
            decision_revision=1,
            decision_hash=sha,
            decision_purpose="initial_execution",
            correlation_id="corr_b2_console_02",
            task_id="task_b2_console_02",
            task_revision=1,
            principal_type="person",
            principal_id=f"prin_emp_{world.claimant.id}",
            decision_type="allow",
            reason_codes=["policy_allowed"],
            policy_set_id="polset_b2_demo",
            policy_version="1.0.0",
            constraints={},
            document={},
            request_hash=sha,
            evaluated_at=now,
            expires_at=now + timedelta(hours=1),
        )
        session.add_all([dec, dec2])
        session.flush()

        # Seed oldest grant first, then 205 newer grants so oldest falls beyond row 200
        oldest_grant = ExecutionGrant(
            company_id=world.company.id,
            grant_id="grnt_b2_console_01",
            idempotency_key="idem_grnt_b2_01",
            decision_id=dec.decision_id,
            decision_revision=1,
            decision_hash=sha,
            decision_purpose="initial_execution",
            decision_type="allow",
            correlation_id="corr_b2_console_01",
            task_id="task_b2_console_01",
            task_revision=1,
            task_idempotency_key="idem_task_b2_01",
            subject_type="person",
            subject_id=f"prin_emp_{world.claimant.id}",
            subject_employee_id=world.claimant.id,
            execution_mode="advisory",
            capabilities=["demo.read@1.0.0"],
            resource_scope={},
            policy_set_id="polset_b2_demo",
            policy_version="1.0.0",
            policy_content_hash=sha,
            tool_contract_version="1.0.0",
            issued_at=now,
            expires_at=now + timedelta(hours=1),
            budget={"max_calls": 1},
            usage={},
            consumption_mode="single_use",
            status="active",
            usable=True,
        )
        session.add(oldest_grant)
        session.flush()

        extra_grants = [
            ExecutionGrant(
                company_id=world.company.id,
                grant_id=f"grnt_b2_page_{idx:03d}",
                idempotency_key=f"idem_grnt_b2_page_{idx:03d}",
                decision_id=dec.decision_id,
                decision_revision=1,
                decision_hash=sha,
                decision_purpose="initial_execution",
                decision_type="allow",
                correlation_id="corr_b2_console_01",
                task_id="task_b2_console_01",
                task_revision=1,
                task_idempotency_key=f"idem_task_b2_page_{idx:03d}",
                subject_type="person",
                subject_id=f"prin_emp_{world.claimant.id}",
                subject_employee_id=world.claimant.id,
                execution_mode="advisory",
                capabilities=["demo.read@1.0.0"],
                resource_scope={},
                policy_set_id="polset_b2_demo",
                policy_version="1.0.0",
                policy_content_hash=sha,
                tool_contract_version="1.0.0",
                issued_at=now,
                expires_at=now + timedelta(hours=1),
                budget={"max_calls": 1},
                usage={},
                consumption_mode="single_use",
                status="active",
                usable=True,
            )
            for idx in range(1, 206)
        ]
        session.add_all(extra_grants)

        dlg = GovernanceDelegation(
            company_id=world.company.id,
            delegation_id="dlg_b2_console_01",
            delegator_employee_id=world.manager.id,
            delegatee_employee_id=world.claimant.id,
            capabilities=["demo.read@1.0.0"],
            resource_scope={},
            policy_version="1.0.0",
            starts_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(hours=2),
            status="active",
        )
        dlg2 = GovernanceDelegation(
            company_id=world.company.id,
            delegation_id="dlg_b2_console_02",
            delegator_employee_id=world.manager.id,
            delegatee_employee_id=world.claimant.id,
            capabilities=["demo.read@1.0.0"],
            resource_scope={},
            policy_version="1.0.0",
            starts_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(hours=2),
            status="active",
        )
        session.add_all([dlg, dlg2])

        si = ServiceIdentity(
            company_id=world.company.id,
            name="svc_b2_alpha",
            description="Batch2 test connector",
            owner_employee_id=world.sysadmin.id,
            status="active",
        )
        si2 = ServiceIdentity(
            company_id=world.company.id,
            name="svc_b2_beta",
            description="Batch2 second connector",
            owner_employee_id=world.sysadmin.id,
            status="active",
        )
        session.add_all([si, si2])
        session.flush()
        emp_role = session.scalar(select(Role).where(Role.name == "employee"))
        assert emp_role is not None
        session.add(ServiceIdentityRole(service_identity_id=si.id, role_id=emp_role.id))
        session.commit()

        pol_v2_id = pol_v2.id
        dlg_row_id = dlg.id

    # Cross-company admin gets 404 on Company 1's policy/grant/delegation mutations
    _login(admin_client, other_adm_no)
    assert (
        admin_client.post(
            f"/admin/governance-console/policies/{pol_v2_id}/publish"
        ).status_code
        == 404
    )
    assert (
        admin_client.post(
            "/admin/governance-console/grants/grnt_b2_console_01/revoke",
            data={"reason_code": "manual_revoke"},
        ).status_code
        == 404
    )
    assert (
        admin_client.post(
            f"/admin/governance-console/delegations/{dlg_row_id}/revoke",
            data={"reason": "attack"},
        ).status_code
        == 404
    )

    # Company 1 admin views all 5 tabs and verifies >200 pagination on grants
    admin_client.cookies.clear()
    _login(admin_client, world.sysadmin.employee_no)

    for tab, needle in (
        ("policies", "polset_b2_demo"),
        ("grants", "grnt_b2_page_205"),
        ("decisions", "gdec_b2_console_01"),
        ("delegations", "dlg_b2_console_01"),
        ("service_identities", "svc_b2_alpha"),
    ):
        page = admin_client.get(f"/admin/governance-console?tab={tab}")
        assert page.status_code == 200, tab
        assert needle in page.text, tab

    # Medium 2: Non-default page_size=40 on grants (206 total -> 6 pages, row 206 on page 6)
    grants_p1 = admin_client.get("/admin/governance-console?tab=grants&page=1&page_size=40")
    assert grants_p1.status_code == 200
    assert "本页 40 条 / 共 206 条" in grants_p1.text
    assert "第 1 / 6 页" in grants_p1.text
    assert "grnt_b2_console_01" not in grants_p1.text

    grants_p6 = admin_client.get("/admin/governance-console?tab=grants&page=6&page_size=40")
    assert grants_p6.status_code == 200
    assert "第 6 / 6 页" in grants_p6.text
    assert "grnt_b2_console_01" in grants_p6.text

    # Verify page=2&page_size=1 pagination across the other 4 governance tabs
    for tab, older_needle, newer_needle in (
        ("policies", "1.0.0", "1.1.0"),
        ("decisions", "gdec_b2_console_01", "gdec_b2_console_02"),
        ("delegations", "dlg_b2_console_01", "dlg_b2_console_02"),
        ("service_identities", "svc_b2_alpha", "svc_b2_beta"),
    ):
        p2 = admin_client.get(
            f"/admin/governance-console?tab={tab}&page=2&page_size=1"
        )
        assert p2.status_code == 200, tab
        assert "第 2 / 2 页" in p2.text, tab
        assert older_needle in p2.text, tab
        assert newer_needle not in p2.text, tab

    # Publish v1.1.0, then rollback to v1.0.0
    assert (
        admin_client.post(
            f"/admin/governance-console/policies/{pol_v2_id}/publish"
        ).status_code
        == 303
    )
    assert (
        admin_client.post(
            "/admin/governance-console/policies/polset_b2_demo/rollback",
            data={"target_version": "1.0.0"},
        ).status_code
        == 303
    )

    with Session(engine) as session:
        active_pol = gov_policies.get_active(
            session, "polset_b2_demo", company_id=world.company.id
        )
        assert active_pol is not None
        assert active_pol.version == "1.1.1"
        v1_row = session.scalar(
            select(GovernancePolicyVersion).where(
                GovernancePolicyVersion.company_id == world.company.id,
                GovernancePolicyVersion.policy_set_id == "polset_b2_demo",
                GovernancePolicyVersion.version == "1.0.0",
            )
        )
        assert v1_row is not None and v1_row.status == "retired"

    # Invalid grant revocation reason -> 422; valid on page 6 (page_size=40) -> 303 preserving both
    assert (
        admin_client.post(
            "/admin/governance-console/grants/grnt_b2_console_01/revoke",
            data={"reason_code": "not_a_valid_reason", "page": "6", "page_size": "40"},
        ).status_code
        == 422
    )
    revoke_p6 = admin_client.post(
        "/admin/governance-console/grants/grnt_b2_console_01/revoke",
        data={"reason_code": "manual_revoke", "page": "6", "page_size": "40"},
    )
    assert revoke_p6.status_code == 303
    assert revoke_p6.headers["location"] == (
        "/admin/governance-console?tab=grants&page=6&page_size=40&notice=grant_revoked"
    )
    after_revoke = admin_client.get(revoke_p6.headers["location"])
    assert after_revoke.status_code == 200
    assert "第 6 / 6 页" in after_revoke.text
    assert "grnt_b2_console_01" in after_revoke.text
    assert "revoked" in after_revoke.text
    with Session(engine) as session:
        g_row = session.scalar(
            select(ExecutionGrant).where(
                ExecutionGrant.grant_id == "grnt_b2_console_01"
            )
        )
        assert g_row is not None and g_row.status == "revoked" and g_row.usable is False

    # Revoke delegation -> 303 + audit event; repeat revoke -> 409
    assert (
        admin_client.post(
            f"/admin/governance-console/delegations/{dlg_row_id}/revoke",
            data={"reason": "role_changed"},
        ).status_code
        == 303
    )
    assert (
        admin_client.post(
            f"/admin/governance-console/delegations/{dlg_row_id}/revoke",
            data={"reason": "again"},
        ).status_code
        == 409
    )

    with Session(engine) as session:
        d_row = session.get(GovernanceDelegation, dlg_row_id)
        assert d_row is not None and d_row.status == "revoked"
        evts = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "governance.delegation.revoked",
                AuditEvent.resource_id == "dlg_b2_console_01",
            )
        ).all()
        assert len(evts) == 1
