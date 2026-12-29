"""Postgres integration tests for P1H-2 registry, health, conflicts, dual gate, Hub discovery."""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.entry_security import load_entry_security_config
from app.api.errors import ApiError
from app.api.hub_app import create_hub_app
from app.api.hub_auth import authenticate_hub_token
from app.api.hub_mcp import resolve_callable_hub_capability
from app.db.models.organization import Company, Department, Employee
from app.dispatch.catalog import (
    CatalogError,
    check_dispatch_gate,
    detect_capability_drift,
    hash_capability_contract,
    hash_service_contract,
    publish_capability,
    publish_service,
    reconcile_contract,
    register_capability,
    register_service,
    remove_service,
    resume_capability,
    resume_service,
    set_service_applicable_companies,
    suspend_service,
    update_service_health,
    verify_capability,
    verify_service,
)
from app.dispatch.contracts import InProcessAdapterSpec
from app.dispatch.registry import ConnectorRegistry
from app.governance import pdp, policies
from app.governance.principal import resolve_employee_principal
from app.governance.tool_contract import resolve_tool_contract
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token, revoke_token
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

    # Write-time registration rejects unregistered internal adapters.
    with pytest.raises(CatalogError) as bad_reg:
        register_service(
            session,
            {
                "service_key": "internal_bad_svc",
                "name": "Bad Internal",
                "transport_protocol": "internal_in_process",
                "auth_mode": "none",
                "driver_kind": "internal_in_process",
                "internal_adapter_id": "core.missing_adapter",
                "internal_adapter_version": "1.0.0",
            },
            actor_id=admin_a.id,
            registry=reg,
        )
    assert bad_reg.value.code == "internal_adapter_unregistered"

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
        registry=reg,
    )
    svc = verify_service(session, svc.id, actor_id=admin_a.id, registry=reg)
    session.flush()
    assert (
        session.execute(
            text("SELECT egress_policy IS NULL FROM dispatch_services WHERE id = :id"),
            {"id": svc.id},
        ).scalar_one()
        is True
    )
    # Publishing an internal_in_process service fails closed if unregistered.
    with pytest.raises(CatalogError) as unreg_svc_pub:
        publish_service(
            session,
            svc.id,
            approver_employee_id=admin_a.id,
            company_ids=[co_a.id],
            expected_contract_hash=svc.contract_hash,
            registry=ConnectorRegistry(),
        )
    assert unreg_svc_pub.value.code == "internal_adapter_unregistered"
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=svc.contract_hash,
        registry=reg,
    )

    # Write-time capability registration rejects unregistered operations.
    bad_op_decl = capability_declaration(
        required_permissions=["expense_claim/read/own"],
        internal_operation="catalog.missing",
    )
    bad_op_decl.pop("request_template", None)
    with pytest.raises(CatalogError) as bad_cap:
        register_capability(
            session,
            service_id=svc.id,
            tool_contract_id="core.bad_op",
            tool_contract_version="1.0.0",
            declaration=bad_op_decl,
            actor_id=admin_a.id,
            registry=reg,
        )
    assert bad_cap.value.code == "internal_adapter_unregistered"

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
        registry=reg,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_a.id, registry=reg)
    # Publishing fails closed if the internal operation is no longer registered.
    with pytest.raises(CatalogError) as unreg_pub:
        publish_capability(
            session,
            cap.id,
            approver_employee_id=admin_a.id,
            company_ids=[co_a.id],
            expected_contract_hash=cap.tool_contract_hash,
            registry=ConnectorRegistry(),
        )
    assert unreg_pub.value.code == "internal_adapter_unregistered"
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap.tool_contract_hash,
        registry=reg,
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
    assert (
        check_dispatch_gate(
            session,
            company_id=co_a.id,
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            registry=ConnectorRegistry(),
        ).reason_code
        == "internal_adapter_unregistered"
    )

    # Obtain real HubActor via authenticate_hub_token.
    actor = authenticate_hub_token(
        session,
        authorization=f"Bearer {tok.plaintext_token}",
        required_scopes=("hub.read",),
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

    # Discovery via MCP hides unhealthy service & capability, then shows it
    # again once restored to healthy (within ONE TestClient lifespan context).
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

    # Stale actor: expired time, role removal, and token revocation all fail closed.
    with pytest.raises(ApiError) as exc_exp:
        resolve_callable_hub_capability(
            session,
            actor=actor,
            hub_tool_name="core.list_items",
            registry=reg,
            now=datetime.now(UTC) + timedelta(hours=2),
        )
    assert exc_exp.value.status_code == 401

    saved_roles = list(
        session.scalars(
            select(EmployeeRole).where(EmployeeRole.employee_id == emp_a.id)
        ).all()
    )
    saved_role_ids = [r.role_id for r in saved_roles]
    session.execute(delete(EmployeeRole).where(EmployeeRole.employee_id == emp_a.id))
    session.commit()
    with pytest.raises(ApiError) as exc_perm:
        resolve_callable_hub_capability(
            session, actor=actor, hub_tool_name="core.list_items", registry=reg
        )
    assert exc_perm.value.status_code == 403
    for rid in saved_role_ids:
        session.add(EmployeeRole(employee_id=emp_a.id, role_id=rid))
    session.commit()

    revoke_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        token_id=tok.token_id,
        reason="stale_actor_test",
    )
    session.commit()
    with pytest.raises(ApiError) as exc_rev:
        resolve_callable_hub_capability(
            session, actor=actor, hub_tool_name="core.list_items", registry=reg
        )
    assert exc_rev.value.status_code == 401

    # Suspend service -> runtime re-check immediately rejects even with fresh token.
    tok2 = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    session.commit()
    actor2 = authenticate_hub_token(
        session,
        authorization=f"Bearer {tok2.plaintext_token}",
        required_scopes=("hub.read",),
    )
    suspend_service(session, svc.id, actor_id=admin_a.id, reason="maintenance")
    session.commit()
    with pytest.raises(ApiError) as exc:
        resolve_callable_hub_capability(
            session, actor=actor2, hub_tool_name="core.list_items", registry=reg
        )
    assert exc.value.status_code == 404
    assert exc.value.code == "not_found"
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
        == "service_suspended"
    )

    # Retire internal_in_process service and verify reconcile_contract preserves
    # internal_adapter_id / internal_adapter_version for historical hash checks.
    remove_service(session, svc.id, actor_id=admin_a.id)
    session.commit()
    rec = reconcile_contract(
        session,
        service_key=svc.service_key,
        tool_contract_id=cap.tool_contract_id,
        tool_contract_version=cap.tool_contract_version,
    )
    assert rec is not None
    assert rec.service_contract["internal_adapter_id"] == "core.internal_query"
    assert rec.service_contract["internal_adapter_version"] == "1.0.0"
    assert hash_service_contract(rec.service_contract) == rec.service_contract_hash
    assert (
        hash_capability_contract(
            service_contract=rec.service_contract,
            tool_contract_id=rec.tool_contract_id,
            tool_contract_version=rec.tool_contract_version,
            declaration=rec.capability_declaration,
        )
        == rec.tool_contract_hash
    )


def test_tool_name_conflict_rejected_within_company_and_allowed_across_companies(
    engine: Engine, session: Session
) -> None:
    co_a, co_b, admin_a, emp_a, admin_b = _seed_org(session)
    resolver = FakeResolver()

    def _pub_mcp(admin_id: int, company_ids: list[int], svc_key: str, contract_id: str, hub_name: str):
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
            company_ids=company_ids,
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

    _svc1, cap1 = _pub_mcp(admin_a.id, [co_a.id], "mcp_one", "one.read", "shared.fetch")
    publish_capability(
        session,
        cap1.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap1.tool_contract_hash,
    )

    # Same company, different service, colliding hub_tool_name -> rejected!
    _svc2, cap2 = _pub_mcp(admin_a.id, [co_a.id], "mcp_two", "two.read", "shared.fetch")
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
    _svc3, cap3 = _pub_mcp(admin_b.id, [co_b.id], "mcp_three", "three.read", "shared.fetch")
    cap3 = publish_capability(
        session,
        cap3.id,
        approver_employee_id=admin_b.id,
        company_ids=[co_b.id],
        expected_contract_hash=cap3.tool_contract_hash,
    )
    assert cap3.lifecycle_status == "PUBLISHED"

    # Multi-company service with disjoint same-name capabilities resumes cleanly.
    svc_multi, cap_ma = _pub_mcp(
        admin_a.id, [co_a.id, co_b.id], "mcp_multi", "multi.alpha", "disjoint.tool"
    )
    cap_ma = publish_capability(
        session,
        cap_ma.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap_ma.tool_contract_hash,
    )
    cap_mb = register_capability(
        session,
        service_id=svc_multi.id,
        tool_contract_id="multi.beta",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(
            tool_mapping={
                "hub_tool_name": "disjoint.tool",
                "upstream_tool_name": "remote_read_b",
                "mapping_version": "1.0.0",
            }
        ),
        actor_id=admin_a.id,
    )
    cap_mb = verify_capability(session, cap_mb.id, actor_id=admin_a.id)
    cap_mb = publish_capability(
        session,
        cap_mb.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_b.id],
        expected_contract_hash=cap_mb.tool_contract_hash,
    )
    suspend_service(session, svc_multi.id, actor_id=admin_a.id, reason="check")
    session.commit()
    resumed_multi = resume_service(
        session,
        svc_multi.id,
        actor_id=admin_a.id,
        observed_contract_hash=svc_multi.contract_hash,
        resolver=resolver,
    )
    assert resumed_multi.lifecycle_status == "PUBLISHED"
    set_service_applicable_companies(
        session,
        svc_multi.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id, co_b.id],
        expected_contract_hash=svc_multi.contract_hash,
    )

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

    # Concurrent publish race across two sessions for the same company -> exactly 1 wins.
    _s_race1, c_race1 = _pub_mcp(admin_a.id, [co_a.id], "mcp_race_one", "race.one", "race.shared")
    _s_race2, c_race2 = _pub_mcp(admin_a.id, [co_a.id], "mcp_race_two", "race.two", "race.shared")
    # Capture plain ints before committing so worker threads never touch expired ORM objects.
    admin_a_id = admin_a.id
    co_a_id = co_a.id
    c_race1_id, c_race1_hash = c_race1.id, c_race1.tool_contract_hash
    c_race2_id, c_race2_hash = c_race2.id, c_race2.tool_contract_hash
    session.commit()

    barrier = threading.Barrier(2)
    results: list[str] = []
    lock = threading.Lock()

    def _attempt_publish(cap_id: int, expected_hash: str) -> None:
        local = Session(engine)
        try:
            barrier.wait(timeout=10)
            publish_capability(
                local,
                cap_id,
                approver_employee_id=admin_a_id,
                company_ids=[co_a_id],
                expected_contract_hash=expected_hash,
            )
            local.commit()
            with lock:
                results.append("ok")
        except CatalogError as e:
            local.rollback()
            with lock:
                results.append(e.code)
        finally:
            local.close()

    t1 = threading.Thread(
        target=_attempt_publish, args=(c_race1_id, c_race1_hash)
    )
    t2 = threading.Thread(
        target=_attempt_publish, args=(c_race2_id, c_race2_hash)
    )
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)
    assert sorted(results) == ["ok", "tool_name_conflict"]

    # Same-transaction publish_service + publish_capability across two sessions
    # for the same company must NOT deadlock on companies KEY SHARE -> NO KEY UPDATE.
    def _prep_verified(svc_key: str, contract_id: str, hub_name: str):
        s = register_service(
            session,
            service_declaration(
                service_key=svc_key,
                transport_protocol="mcp_streamable_http",
                driver_kind="mcp_streamable_http",
            ),
            actor_id=admin_a_id,
        )
        s = verify_service(session, s.id, actor_id=admin_a_id, resolver=resolver)
        c = register_capability(
            session,
            service_id=s.id,
            tool_contract_id=contract_id,
            tool_contract_version="1.0.0",
            declaration=capability_declaration(
                tool_mapping={
                    "hub_tool_name": hub_name,
                    "upstream_tool_name": "remote_read",
                    "mapping_version": "1.0.0",
                }
            ),
            actor_id=admin_a_id,
        )
        c = verify_capability(session, c.id, actor_id=admin_a_id)
        return s, c

    tx_s1, tx_c1 = _prep_verified("mcp_tx_one", "tx.one", "tx.unique_one")
    tx_s2, tx_c2 = _prep_verified("mcp_tx_two", "tx.two", "tx.unique_two")
    tx_args = (
        (tx_s1.id, tx_s1.contract_hash, tx_c1.id, tx_c1.tool_contract_hash),
        (tx_s2.id, tx_s2.contract_hash, tx_c2.id, tx_c2.tool_contract_hash),
    )
    session.commit()

    tx_barrier = threading.Barrier(2)
    tx_results: list[str] = []

    def _publish_svc_and_cap(svc_id, svc_hash, cap_id, cap_hash) -> None:
        local = Session(engine)
        try:
            publish_service(
                local,
                svc_id,
                approver_employee_id=admin_a_id,
                company_ids=[co_a_id],
                expected_contract_hash=svc_hash,
            )
            tx_barrier.wait(timeout=10)
            publish_capability(
                local,
                cap_id,
                approver_employee_id=admin_a_id,
                company_ids=[co_a_id],
                expected_contract_hash=cap_hash,
            )
            local.commit()
            with lock:
                tx_results.append("ok")
        except Exception as e:  # noqa: BLE001
            local.rollback()
            with lock:
                tx_results.append(type(e).__name__ + ":" + str(e))
        finally:
            local.close()

    tt1 = threading.Thread(target=_publish_svc_and_cap, args=tx_args[0])
    tt2 = threading.Thread(target=_publish_svc_and_cap, args=tx_args[1])
    tt1.start()
    tt2.start()
    tt1.join(timeout=15)
    tt2.join(timeout=15)
    assert tx_results == ["ok", "ok"]

    # Duplicate (tool_contract_id, tool_contract_version) with distinct aliases
    # inserted out-of-band must be hidden by discovery AND rejected at runtime.
    _s_dup, c_dup = _pub_mcp(admin_a.id, [co_a.id], "mcp_dup_alias", "one.read", "unique.alias")
    session.execute(
        text(
            "UPDATE dispatch_capabilities SET lifecycle_status = 'PUBLISHED', "
            "approver_employee_id = :approver, approved_at = now(), "
            "approved_contract_hash = tool_contract_hash, published_at = now() "
            "WHERE id = :id"
        ),
        {"id": c_dup.id, "approver": admin_a.id},
    )
    session.execute(
        text(
            "INSERT INTO dispatch_capability_companies (capability_id, company_id) "
            "VALUES (:cid, :company_id)"
        ),
        {"cid": c_dup.id, "company_id": co_a.id},
    )
    tok = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read",),
        ttl=3600,
    )
    session.commit()
    actor = authenticate_hub_token(
        session,
        authorization=f"Bearer {tok.plaintext_token}",
        required_scopes=("hub.read",),
    )
    with pytest.raises(ApiError) as dup_exc:
        resolve_callable_hub_capability(
            session, actor=actor, hub_tool_name="unique.alias"
        )
    assert dup_exc.value.code == "tool_name_conflict"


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

    admin_gov = resolve_employee_principal(session, employee_id=admin_a.id)
    emp_gov = resolve_employee_principal(session, employee_id=emp_a.id)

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

    # Stale/mismatched valid-format digest must deny with tool_contract_mismatch
    # even when a policy rule allows without gates.
    deny_mismatch = pdp.evaluate(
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
        tool_contract_hash="0" * 64,
        pre_evaluation=True,
    )
    assert deny_mismatch.decision_type == "deny"
    assert "tool_contract_mismatch" in deny_mismatch.reason_codes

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

    needs_gate = pdp.evaluate(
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
    # P3-1: policy v2.0.0 defaults to approve_then_confirm dual-gate order.
    assert needs_gate.decision_type == "needs_approval"
    assert needs_gate.constraints["required_confirmation"] is True
    assert needs_gate.constraints["required_approval"] is True

    # Historical suspended capability with confirmation_policy="none" and old
    # hash must NEVER be matched as current contract when presented to PDP.
    old_svc = register_service(
        session,
        service_declaration(service_key="dual_hist_svc"),
        actor_id=admin_a.id,
    )
    old_svc = verify_service(session, old_svc.id, actor_id=admin_a.id, resolver=resolver)
    old_svc = publish_service(
        session,
        old_svc.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=old_svc.contract_hash,
    )
    old_cap = register_capability(
        session,
        service_id=old_svc.id,
        tool_contract_id="dual.hist",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(
            confirmation_policy="none",
            risk={"level": "low", "side_effects": ["read_only"]},
            required_permissions=["expense_claim/read/own"],
        ),
        actor_id=admin_a.id,
    )
    old_cap = verify_capability(session, old_cap.id, actor_id=admin_a.id)
    old_cap = publish_capability(
        session,
        old_cap.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=old_cap.tool_contract_hash,
    )
    suspend_service(session, old_svc.id, actor_id=admin_a.id, reason="replaced")
    new_svc = register_service(
        session,
        service_declaration(service_key="dual_curr_svc"),
        actor_id=admin_a.id,
    )
    new_svc = verify_service(session, new_svc.id, actor_id=admin_a.id, resolver=resolver)
    new_svc = publish_service(
        session,
        new_svc.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=new_svc.contract_hash,
    )
    new_cap = register_capability(
        session,
        service_id=new_svc.id,
        tool_contract_id="dual.hist",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(
            confirmation_policy="confirm_and_approve",
            risk={"level": "low", "side_effects": ["read_only"]},
            required_permissions=["expense_claim/read/own"],
        ),
        actor_id=admin_a.id,
    )
    new_cap = verify_capability(session, new_cap.id, actor_id=admin_a.id)
    new_cap = publish_capability(
        session,
        new_cap.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=new_cap.tool_contract_hash,
    )
    draft_hist = policies.create_draft(
        session,
        document={
            "policy_set_id": "polset_hist_check",
            "version": "1.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "r_hist_none",
                    "capability": "dual.hist@1.0.0",
                    "allowed_scope_types": ["self"],
                    "required_confirmation": False,
                    "required_approval": False,
                    "risk_levels": ["low"],
                }
            ],
        },
        principal=admin_gov,
    )
    policies.publish(session, policy_version_id=draft_hist.id, principal=admin_gov)
    session.commit()

    deny_hist = pdp.evaluate(
        session,
        emp_gov,
        capability="dual.hist@1.0.0",
        policy_set_id="polset_hist_check",
        risk="low",
        execution_mode="governed_resource_access",
        resource_scope={
            "scope_type": "self",
            "resource_ids": ["res_doc1"],
            "data_classifications": ["internal"],
        },
        tool_contract_id="dual.hist",
        tool_contract_version="1.0.0",
        tool_contract_hash=old_cap.tool_contract_hash,
        pre_evaluation=True,
    )
    assert deny_hist.decision_type == "deny"
    assert "tool_contract_mismatch" in deny_hist.reason_codes

    # Omitting all three tool_contract fields on a catalog-bound capability
    # must fail closed with tool_contract_mismatch (never bypass dual gate).
    deny_omitted = pdp.evaluate(
        session,
        emp_gov,
        capability="dual.hist@1.0.0",
        policy_set_id="polset_hist_check",
        risk="low",
        execution_mode="governed_resource_access",
        resource_scope={
            "scope_type": "self",
            "resource_ids": ["res_doc1"],
            "data_classifications": ["internal"],
        },
        pre_evaluation=True,
    )
    assert deny_omitted.decision_type == "deny"
    assert "tool_contract_mismatch" in deny_omitted.reason_codes

    # Marking the live service unhealthy must cause PDP to deny even with the
    # original valid tool_contract_hash.
    update_service_health(session, new_svc.id, health_status="unhealthy", actor_id=admin_a.id)
    session.commit()
    deny_unhealthy = pdp.evaluate(
        session,
        emp_gov,
        capability="dual.hist@1.0.0",
        policy_set_id="polset_hist_check",
        risk="low",
        execution_mode="governed_resource_access",
        resource_scope={
            "scope_type": "self",
            "resource_ids": ["res_doc1"],
            "data_classifications": ["internal"],
        },
        tool_contract_id="dual.hist",
        tool_contract_version="1.0.0",
        tool_contract_hash=new_cap.tool_contract_hash,
        pre_evaluation=True,
    )
    assert deny_unhealthy.decision_type == "deny"
    assert "tool_contract_mismatch" in deny_unhealthy.reason_codes

    # Cross-tenant isolation: Company B registering/publishing a capability must
    # NOT block Company A's standalone evaluation of the same capability name.
    co_b = session.scalar(
        select(Company).where(Company.id != co_a.id).limit(1)
    )
    admin_b = session.scalar(
        select(Employee).where(Employee.company_id == co_b.id).limit(1)
    )
    svc_b = register_service(
        session,
        service_declaration(service_key="iso_co_b_svc"),
        actor_id=admin_b.id,
    )
    svc_b = verify_service(session, svc_b.id, actor_id=admin_b.id, resolver=resolver)
    svc_b = publish_service(
        session,
        svc_b.id,
        approver_employee_id=admin_b.id,
        company_ids=[co_b.id],
        expected_contract_hash=svc_b.contract_hash,
    )
    cap_b = register_capability(
        session,
        service_id=svc_b.id,
        tool_contract_id="tenant.only_b",
        tool_contract_version="1.0.0",
        declaration=capability_declaration(
            confirmation_policy="confirm_and_approve",
            risk={"level": "low", "side_effects": ["read_only"]},
            required_permissions=["expense_claim/read/own"],
        ),
        actor_id=admin_b.id,
    )
    cap_b = verify_capability(session, cap_b.id, actor_id=admin_b.id)
    publish_capability(
        session,
        cap_b.id,
        approver_employee_id=admin_b.id,
        company_ids=[co_b.id],
        expected_contract_hash=cap_b.tool_contract_hash,
    )
    draft_iso = policies.create_draft(
        session,
        document={
            "policy_set_id": "polset_tenant_iso",
            "version": "1.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "r_tenant_iso",
                    "capability": "tenant.only_b@1.0.0",
                    "allowed_scope_types": ["self"],
                    "required_confirmation": False,
                    "required_approval": False,
                    "risk_levels": ["low"],
                }
            ],
        },
        principal=admin_gov,
    )
    policies.publish(session, policy_version_id=draft_iso.id, principal=admin_gov)
    session.commit()

    co_a_standalone = pdp.evaluate(
        session,
        emp_gov,
        capability="tenant.only_b@1.0.0",
        policy_set_id="polset_tenant_iso",
        risk="low",
        execution_mode="governed_resource_access",
        resource_scope={
            "scope_type": "self",
            "resource_ids": ["res_doc1"],
            "data_classifications": ["internal"],
        },
        pre_evaluation=True,
    )
    assert co_a_standalone.decision_type == "pre_evaluation"
