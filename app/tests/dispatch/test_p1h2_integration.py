"""Postgres integration tests for P1H-2 registry, health, conflicts, dual gate, Hub discovery."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.entry_security import load_entry_security_config
from app.api.errors import ApiError
from app.api.hub_app import create_hub_app
from app.api.hub_auth import HubActor
from app.api.hub_mcp import resolve_callable_hub_capability
from app.db.models.organization import Company, Department, Employee
from app.dispatch.catalog import (
    CatalogError,
    check_dispatch_gate,
    detect_capability_drift,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    resume_capability,
    suspend_service,
    update_service_health,
    verify_capability,
    verify_service,
)
from app.dispatch.contracts import InProcessAdapterSpec
from app.dispatch.registry import ConnectorRegistry
from app.governance import pdp, policies
from app.governance.principal import from_employee_principal
from app.governance.tool_contract import resolve_tool_contract
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeRole, Role
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import (
    FakeResolver,
    capability_declaration,
    service_declaration,
)

INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest-p1h2", "version": "1.0.0"},
    },
}
JSON_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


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


def _seed_org(session: Session):
    co_a = Company(name=f"P1H2 Co A {uuid.uuid4().hex[:6]}", status="active")
    co_b = Company(name=f"P1H2 Co B {uuid.uuid4().hex[:6]}", status="active")
    session.add_all([co_a, co_b])
    session.flush()
    dept_a = Department(company_id=co_a.id, name="Ops")
    dept_b = Department(company_id=co_b.id, name="Ops")
    session.add_all([dept_a, dept_b])
    session.flush()
    admin_a = Employee(
        company_id=co_a.id, department_id=dept_a.id, employee_no="P1H2-ADM-A", status="active"
    )
    emp_a = Employee(
        company_id=co_a.id, department_id=dept_a.id, employee_no="P1H2-EMP-A", status="active"
    )
    admin_b = Employee(
        company_id=co_b.id, department_id=dept_b.id, employee_no="P1H2-ADM-B", status="active"
    )
    session.add_all([admin_a, emp_a, admin_b])
    session.flush()
    sysadmin = session.scalar(select(Role).where(Role.name == "sysadmin"))
    employee = session.scalar(select(Role).where(Role.name == "employee"))
    assert sysadmin is not None and employee is not None
    session.add_all(
        [
            EmployeeRole(employee_id=admin_a.id, role_id=sysadmin.id),
            EmployeeRole(employee_id=emp_a.id, role_id=employee.id),
            EmployeeRole(employee_id=admin_b.id, role_id=sysadmin.id),
        ]
    )
    session.flush()
    return co_a, co_b, admin_a, emp_a, admin_b


def test_internal_adapter_health_discovery_and_runtime_recheck(
    engine: Engine, session: Session
) -> None:
    co_a, co_b, admin_a, emp_a, _admin_b = _seed_org(session)
    reg = ConnectorRegistry()
    reg.register(
        InProcessAdapterSpec(
            adapter_id="core.internal_query",
            version="1.0.0",
            operations=frozenset({"catalog.read", "task.status_read"}),
        )
    )

    svc = register_service(
        session,
        {
            "service_key": "internal_core_svc",
            "name": "Internal Core",
            "transport_protocol": "internal_in_process",
            "auth_mode": "none",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": "core.internal_query",
            "internal_adapter_version": "1.0.0",
        },
        actor_id=admin_a.id,
    )
    svc = verify_service(session, svc.id, actor_id=admin_a.id, registry=reg)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=svc.contract_hash,
    )

    decl = capability_declaration(
        required_permissions=["expense_claim/read/own"],
        internal_operation="catalog.read",
        tool_mapping={"hub_tool_name": "core.list_items"},
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="core.catalog_read",
        tool_contract_version="1.0.0",
        declaration=decl,
        actor_id=admin_a.id,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_a.id, registry=reg)
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap.tool_contract_hash,
    )
    svc = update_service_health(
        session, svc.id, health_status="healthy", actor_id=admin_a.id
    )
    tok = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    session.commit()

    # Governance tool_contract resolution carries driver/internal/mapping fields.
    resolved = resolve_tool_contract(
        session,
        company_id=co_a.id,
        capability="core.catalog_read@1.0.0",
        registry=reg,
    )
    assert resolved.driver_kind == "internal_in_process"
    assert resolved.hub_tool_name == "core.list_items"
    assert resolved.internal_adapter_id == "core.internal_query"
    assert resolved.internal_operation == "catalog.read"

    # Cross-company resolution denied.
    assert (
        check_dispatch_gate(
            session,
            company_id=co_b.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            registry=reg,
        ).reason_code
        == "company_not_applicable"
    )

    # Unregistered adapter fails gate closed.
    empty_reg = ConnectorRegistry()
    assert (
        check_dispatch_gate(
            session,
            company_id=co_a.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            registry=empty_reg,
        ).reason_code
        == "internal_adapter_unregistered"
    )

    gov = from_employee_principal(session, Principal(employee_id=emp_a.id, company_id=co_a.id))
    actor = HubActor(
        token_id=tok.token_id,
        employee_id=emp_a.id,
        company_id=co_a.id,
        scopes=("hub.read",),
        governance=gov,
        request_id="req_p1h2",
    )

    # Healthy: runtime re-check succeeds.
    got_svc, got_cap = resolve_callable_hub_capability(
        session, actor=actor, hub_tool_name="core.list_items", registry=reg
    )
    assert got_svc.id == svc.id and got_cap.id == cap.id

    # Mark unhealthy -> gate rejects, runtime re-check rejects, discovery hides!
    update_service_health(session, svc.id, health_status="unhealthy", actor_id=admin_a.id)
    session.commit()
    assert (
        check_dispatch_gate(
            session,
            company_id=co_a.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            registry=reg,
        ).reason_code
        == "service_unhealthy"
    )
    with pytest.raises(ApiError) as exc:
        resolve_callable_hub_capability(
            session, actor=actor, hub_tool_name="core.list_items", registry=reg
        )
    assert exc.value.code == "service_unhealthy"

    # Discovery via MCP hides unhealthy service & capability.
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    hub_app = create_hub_app(
        session_factory=factory,
        security_config=load_entry_security_config("hub", env={}),
    )
    with TestClient(hub_app, base_url="http://127.0.0.1:8100") as client:
        auth_h = {**JSON_HEADERS, "Authorization": f"Bearer {tok.plaintext_token}"}
        assert client.post("/mcp", json=INIT_BODY, headers=auth_h).status_code == 200
        res = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "hub.capabilities.search", "arguments": {}},
            },
            headers=auth_h,
        )
        data = json.loads(res.json()["result"]["content"][0]["text"])
        assert data["capabilities"] == []

    # Restore healthy -> visible again with health_status + hub_tool_name + read_only=True.
    update_service_health(session, svc.id, health_status="healthy", actor_id=admin_a.id)
    session.commit()
    with TestClient(hub_app, base_url="http://127.0.0.1:8100") as client:
        auth_h = {**JSON_HEADERS, "Authorization": f"Bearer {tok.plaintext_token}"}
        assert client.post("/mcp", json=INIT_BODY, headers=auth_h).status_code == 200
        res = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "hub.capabilities.search", "arguments": {}},
            },
            headers=auth_h,
        )
        data = json.loads(res.json()["result"]["content"][0]["text"])
        assert len(data["capabilities"]) == 1
        item = data["capabilities"][0]
        assert item["hub_tool_name"] == "core.list_items"
        assert item["health_status"] == "healthy"
        assert item["driver_kind"] == "internal_in_process"
        assert item["read_only"] is True

    # Suspend service -> runtime re-check immediately rejects.
    suspend_service(session, svc.id, actor_id=admin_a.id, reason="maintenance")
    session.commit()
    with pytest.raises(ApiError) as exc:
        resolve_callable_hub_capability(
            session, actor=actor, hub_tool_name="core.list_items", registry=reg
        )
    assert exc.value.code == "service_suspended"


def test_tool_name_conflict_rejected_within_company_and_allowed_across_companies(
    session: Session,
) -> None:
    co_a, co_b, admin_a, _emp_a, admin_b = _seed_org(session)
    resolver = FakeResolver()

    def _pub_mcp(admin_id: int, company_id: int, svc_key: str, contract_id: str, hub_name: str):
        svc = register_service(
            session,
            service_declaration(
                service_key=svc_key,
                transport_protocol="mcp_streamable_http",
                driver_kind="mcp_streamable_http",
            ),
            actor_id=admin_id,
        )
        svc = verify_service(session, svc.id, actor_id=admin_id, resolver=resolver)
        svc = publish_service(
            session,
            svc.id,
            approver_employee_id=admin_id,
            company_ids=[company_id],
            expected_contract_hash=svc.contract_hash,
        )
        cap = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id=contract_id,
            tool_contract_version="1.0.0",
            declaration=capability_declaration(
                tool_mapping={
                    "hub_tool_name": hub_name,
                    "upstream_tool_name": "remote_read",
                    "mapping_version": "1.0.0",
                }
            ),
            actor_id=admin_id,
        )
        cap = verify_capability(session, cap.id, actor_id=admin_id)
        return svc, cap

    _svc1, cap1 = _pub_mcp(admin_a.id, co_a.id, "mcp_one", "one.read", "shared.fetch")
    publish_capability(
        session,
        cap1.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap1.tool_contract_hash,
    )

    # Same company, different service, colliding hub_tool_name -> rejected!
    _svc2, cap2 = _pub_mcp(admin_a.id, co_a.id, "mcp_two", "two.read", "shared.fetch")
    with pytest.raises(CatalogError) as exc:
        publish_capability(
            session,
            cap2.id,
            approver_employee_id=admin_a.id,
            company_ids=[co_a.id],
            expected_contract_hash=cap2.tool_contract_hash,
        )
    assert exc.value.code == "tool_name_conflict"

    # Different company with same hub_tool_name -> allowed!
    _svc3, cap3 = _pub_mcp(admin_b.id, co_b.id, "mcp_three", "three.read", "shared.fetch")
    cap3 = publish_capability(
        session,
        cap3.id,
        approver_employee_id=admin_b.id,
        company_ids=[co_b.id],
        expected_contract_hash=cap3.tool_contract_hash,
    )
    assert cap3.lifecycle_status == "PUBLISHED"

    # Mapping drift on cap1 auto-suspends it!
    cap1_drifted = detect_capability_drift(
        session, cap1.id, observed_contract_hash="0" * 64
    )
    assert cap1_drifted.lifecycle_status == "SUSPENDED"
    cap1_resumed = resume_capability(
        session,
        cap1.id,
        actor_id=admin_a.id,
        observed_contract_hash=cap1.tool_contract_hash,
    )
    assert cap1_resumed.lifecycle_status == "PUBLISHED"


def test_confirm_and_approve_dual_gate_fails_closed_on_under_specified_policy(
    session: Session,
) -> None:
    co_a, _co_b, admin_a, emp_a, _admin_b = _seed_org(session)
    resolver = FakeResolver()
    svc = register_service(
        session,
        service_declaration(service_key="dual_gate_svc"),
        actor_id=admin_a.id,
    )
    svc = verify_service(session, svc.id, actor_id=admin_a.id, resolver=resolver)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=svc.contract_hash,
    )
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="dual.write",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(
            confirmation_policy="confirm_and_approve",
            risk={"level": "high", "side_effects": ["write"]},
            required_permissions=["expense_claim/create/own"],
        ),
        actor_id=admin_a.id,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_a.id)
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap.tool_contract_hash,
    )
    session.commit()

    admin_gov = from_employee_principal(
        session, Principal(employee_id=admin_a.id, company_id=co_a.id)
    )
    emp_gov = from_employee_principal(
        session, Principal(employee_id=emp_a.id, company_id=co_a.id)
    )

    # Under-specified policy (only required_confirmation=True, missing required_approval).
    draft_old = policies.create_draft(
        session,
        document={
            "policy_set_id": "polset_dual",
            "version": "1.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "r_dual_old",
                    "capability": "dual.write@1.0.0",
                    "allowed_scope_types": ["self"],
                    "required_confirmation": True,
                    "required_approval": False,
                    "risk_levels": ["high"],
                }
            ],
        },
        principal=admin_gov,
    )
    policies.publish(session, policy_version_id=draft_old.id, principal=admin_gov)
    session.commit()

    deny_old = pdp.evaluate(
        session,
        emp_gov,
        capability="dual.write@1.0.0",
        policy_set_id="polset_dual",
        risk="high",
        execution_mode="governed_resource_access",
        resource_scope={
            "scope_type": "self",
            "resource_ids": ["res_doc1"],
            "data_classifications": ["internal"],
        },
        tool_contract_id="dual.write",
        tool_contract_version="1.0.0",
        tool_contract_hash=cap.tool_contract_hash,
        pre_evaluation=True,
    )
    assert deny_old.decision_type == "deny"
    assert "policy_version_invalid" in deny_old.reason_codes

    # Upgraded policy expressing BOTH confirmation and approval succeeds into gate.
    draft_dual = policies.create_draft(
        session,
        document={
            "policy_set_id": "polset_dual",
            "version": "2.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "r_dual_new",
                    "capability": "dual.write@1.0.0",
                    "allowed_scope_types": ["self"],
                    "required_confirmation": True,
                    "required_approval": True,
                    "risk_levels": ["high"],
                }
            ],
        },
        principal=admin_gov,
    )
    policies.publish(session, policy_version_id=draft_dual.id, principal=admin_gov)
    session.commit()

    needs_conf = pdp.evaluate(
        session,
        emp_gov,
        capability="dual.write@1.0.0",
        policy_set_id="polset_dual",
        risk="high",
        execution_mode="governed_resource_access",
        resource_scope={
            "scope_type": "self",
            "resource_ids": ["res_doc1"],
            "data_classifications": ["internal"],
        },
        tool_contract_id="dual.write",
        tool_contract_version="1.0.0",
        tool_contract_hash=cap.tool_contract_hash,
        pre_evaluation=True,
    )
    assert needs_conf.decision_type == "needs_confirmation"
    assert needs_conf.constraints["required_confirmation"] is True
    assert needs_conf.constraints["required_approval"] is True
