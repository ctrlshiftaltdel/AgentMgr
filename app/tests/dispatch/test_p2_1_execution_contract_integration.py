"""PostgreSQL integration tests for Phase 2 · P2-1:
- execute_connector_step catalog gate & negative checks (unpublished/suspended/
  removed/hash drift/unhealthy/wrong company/disallowed driver/operation mismatch);
- Pluggable FakeFinanceAdapter assembly, invocation, failure & unknown branches,
  provenance spoofing defense, and audit segregation (test_double vs real);
- Hub E2E execution with FakeFinanceAdapter (normal + UNKNOWN timeout locking
  BusinessOperation in unknown state).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.entry_security import EntrySecurityConfig
from app.api.hub_app import create_hub_app
from app.api.hub_auth import authenticate_hub_token
from app.api.hub_service import (
    HUB_TEST_DOUBLE_EVIDENCE_REF,
    execute_hub_task,
    submit_hub_request,
)
from app.security.decisions.service import DecisionHtmlResult, TEMPLATE_HUB_NOTICE
from app.audit.models import AuditEvent
from app.db.models.organization import Company, Department, Employee
from app.dispatch import (
    AUDIT_CONNECTOR_STEP,
    ConnectorInvocationInput,
    ConnectorOutcomeCategory,
    ConnectorRegistry,
    EvidenceProvenance,
    InProcessAdapterSpec,
    SideEffectDisposition,
    TestDoubleEvidenceError,
    assert_real_environment_evidence,
    execute_connector_step,
)
from app.dispatch.assembly import (
    assemble_builtin_adapters,
    assemble_finance_test_double,
)
from app.dispatch.catalog import (
    detect_capability_drift,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    remove_service,
    suspend_service,
    update_service_health,
    verify_capability,
    verify_service,
)
from app.dispatch.contracts import (
    TEST_DOUBLE_EVIDENCE_PREFIX,
    InProcessAdapterContext,
    InProcessAdapterExecutionError,
    InProcessExecutionResult,
)
from app.dispatch.fakes import (
    FAKE_FINANCE_ADAPTER_ID,
    FAKE_FINANCE_ADAPTER_VERSION,
    FakeFinanceScenario,
)
from app.governance import policies
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeRole, Role
from app.plans.models import BusinessOperation
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import capability_declaration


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
    co_a = Company(name=f"P21 Co A {uuid.uuid4().hex[:6]}", status="active")
    co_b = Company(name=f"P21 Co B {uuid.uuid4().hex[:6]}", status="active")
    session.add_all([co_a, co_b])
    session.flush()
    dept_a = Department(company_id=co_a.id, name="Finance")
    dept_b = Department(company_id=co_b.id, name="Finance")
    session.add_all([dept_a, dept_b])
    session.flush()
    admin_a = Employee(
        company_id=co_a.id,
        department_id=dept_a.id,
        employee_no="P21-ADM-A",
        status="active",
    )
    emp_a = Employee(
        company_id=co_a.id,
        department_id=dept_a.id,
        employee_no="P21-EMP-A",
        status="active",
    )
    session.add_all([admin_a, emp_a])
    session.flush()
    sysadmin = session.scalar(select(Role).where(Role.name == "sysadmin"))
    employee = session.scalar(select(Role).where(Role.name == "employee"))
    assert sysadmin is not None and employee is not None
    session.add_all(
        [
            EmployeeRole(employee_id=admin_a.id, role_id=sysadmin.id),
            EmployeeRole(employee_id=emp_a.id, role_id=employee.id),
        ]
    )
    session.flush()
    return co_a, co_b, admin_a, emp_a


def _register_fake_finance_catalog(
    session: Session,
    *,
    admin_id: int,
    company_ids: list[int],
    registry: ConnectorRegistry,
    publish: bool = True,
    service_key: str = "fake_finance_svc",
    operation: str = "voucher_draft.create",
    tool_contract_id: str = "finance.voucher_draft.create",
    hub_tool_name: str = "finance.voucher_draft.create",
    read_only: bool = False,
):
    svc = register_service(
        session,
        {
            "service_key": service_key,
            "name": "Fake Finance Test Double",
            "transport_protocol": "internal_in_process",
            "auth_mode": "none",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": FAKE_FINANCE_ADAPTER_ID,
            "internal_adapter_version": FAKE_FINANCE_ADAPTER_VERSION,
        },
        actor_id=admin_id,
        registry=registry,
    )
    svc = verify_service(session, svc.id, actor_id=admin_id, registry=registry)
    if publish:
        svc = publish_service(
            session,
            svc.id,
            approver_employee_id=admin_id,
            company_ids=company_ids,
            expected_contract_hash=svc.contract_hash,
            registry=registry,
        )
        svc = update_service_health(
            session, svc.id, health_status="healthy", actor_id=admin_id
        )

    decl = capability_declaration(
        required_permissions=["expense_claim/create/own"],
        internal_operation=operation,
        confirmation_policy="none",
        risk={
            "level": "low",
            "side_effects": ["read_only"] if read_only else ["write"],
        },
        tool_mapping={"hub_tool_name": hub_tool_name},
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version="1.0.0",
        declaration=decl,
        actor_id=admin_id,
        registry=registry,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_id, registry=registry)
    if publish:
        cap = publish_capability(
            session,
            cap.id,
            approver_employee_id=admin_id,
            company_ids=company_ids,
            expected_contract_hash=cap.tool_contract_hash,
            registry=registry,
        )
    session.flush()
    return svc, cap


def test_execute_connector_step_gate_negative_checks(session: Session) -> None:
    co_a, co_b, admin_a, emp_a = _seed_org(session)
    reg = ConnectorRegistry()
    assemble_builtin_adapters(reg)
    fake = assemble_finance_test_double(reg)

    # 1. Unpublished service/capability is blocked before invocation.
    svc_unpub, cap_unpub = _register_fake_finance_catalog(
        session,
        admin_id=admin_a.id,
        company_ids=[co_a.id],
        registry=reg,
        publish=False,
        service_key="fake_finance_unpub",
    )
    res_unpub = execute_connector_step(
        session,
        invocation=ConnectorInvocationInput(
            company_id=co_a.id,
            employee_id=emp_a.id,
            principal_id=f"emp_{emp_a.id}",
            task_id="task_unpub",
            call_id="call_unpub_1",
            service_key=svc_unpub.service_key,
            tool_contract_id=cap_unpub.tool_contract_id,
            tool_contract_version=cap_unpub.tool_contract_version,
            tool_contract_hash=cap_unpub.tool_contract_hash,
            driver_kind="internal_in_process",
            operation="voucher_draft.create",
            payload={"invoice_ref": "INV-1", "currency": "CNY", "amount": "50.00"},
        ),
        registry=reg,
    )
    assert res_unpub.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_unpub.reason_code == "service_not_published"
    assert fake.list_drafts() == ()

    # Publish a live test-double service for subsequent gate checks.
    svc, cap = _register_fake_finance_catalog(
        session,
        admin_id=admin_a.id,
        company_ids=[co_a.id],
        registry=reg,
        publish=True,
        service_key="fake_finance_live",
    )

    def _inv(**overrides) -> ConnectorInvocationInput:
        base = {
            "company_id": co_a.id,
            "employee_id": emp_a.id,
            "principal_id": f"emp_{emp_a.id}",
            "task_id": "task_gate",
            "call_id": f"call_{uuid.uuid4().hex[:8]}",
            "service_key": svc.service_key,
            "tool_contract_id": cap.tool_contract_id,
            "tool_contract_version": cap.tool_contract_version,
            "tool_contract_hash": cap.tool_contract_hash,
            "driver_kind": "internal_in_process",
            "operation": "voucher_draft.create",
            "payload": {"invoice_ref": "INV-2", "currency": "CNY", "amount": "50.00"},
            "operation_key": "op_gate_1",
        }
        base.update(overrides)
        return ConnectorInvocationInput(**base)

    # 2. Disallowed driver blocked before touching catalog/adapter.
    res_drv = execute_connector_step(
        session, invocation=_inv(driver_kind="http_template"), registry=reg
    )
    assert res_drv.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_drv.reason_code == "driver_not_supported"

    # 3. Contract hash drift blocked.
    res_hash = execute_connector_step(
        session, invocation=_inv(tool_contract_hash="0" * 64), registry=reg
    )
    assert res_hash.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_hash.reason_code == "contract_hash_mismatch"

    # 4. Wrong company blocked.
    res_co = execute_connector_step(
        session, invocation=_inv(company_id=co_b.id), registry=reg
    )
    assert res_co.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_co.reason_code == "company_not_applicable"

    # 5. Unregistered adapter in registry blocked.
    res_unreg = execute_connector_step(
        session, invocation=_inv(), registry=ConnectorRegistry()
    )
    assert res_unreg.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_unreg.reason_code == "internal_adapter_unregistered"

    # 6. Operation mismatch blocked.
    res_op = execute_connector_step(
        session, invocation=_inv(operation="voucher_draft.read"), registry=reg
    )
    assert res_op.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_op.reason_code == "operation_mismatch"

    # 7. Unhealthy service blocked.
    update_service_health(session, svc.id, health_status="unhealthy", actor_id=admin_a.id)
    res_unhealthy = execute_connector_step(session, invocation=_inv(), registry=reg)
    assert res_unhealthy.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_unhealthy.reason_code == "service_unhealthy"
    update_service_health(session, svc.id, health_status="healthy", actor_id=admin_a.id)

    # 8. Capability drift auto-suspends and blocks.
    detect_capability_drift(session, cap.id, observed_contract_hash="f" * 64)
    res_drift = execute_connector_step(session, invocation=_inv(), registry=reg)
    assert res_drift.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_drift.reason_code == "capability_suspended_contract_drift"

    # 9. Suspended & removed service blocked.
    suspend_service(session, svc.id, actor_id=admin_a.id, reason="p21_test")
    res_susp = execute_connector_step(session, invocation=_inv(), registry=reg)
    assert res_susp.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_susp.reason_code == "service_suspended"

    remove_service(session, svc.id, actor_id=admin_a.id)
    res_rem = execute_connector_step(session, invocation=_inv(), registry=reg)
    assert res_rem.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_rem.reason_code == "service_removed"

    assert fake.list_drafts() == ()


def test_execute_connector_step_fake_finance_scenarios_and_audit_segregation(
    session: Session,
) -> None:
    co_a, _co_b, admin_a, emp_a = _seed_org(session)
    reg = ConnectorRegistry()
    assemble_builtin_adapters(reg)
    fake = assemble_finance_test_double(reg)

    svc, cap = _register_fake_finance_catalog(
        session,
        admin_id=admin_a.id,
        company_ids=[co_a.id],
        registry=reg,
        publish=True,
        service_key="fake_finance_exec",
    )

    def _run(call_id: str, op_key: str, payload: dict):
        return execute_connector_step(
            session,
            invocation=ConnectorInvocationInput(
                company_id=co_a.id,
                employee_id=emp_a.id,
                principal_id=f"emp_{emp_a.id}",
                task_id=f"task_{call_id}",
                call_id=call_id,
                service_key=svc.service_key,
                tool_contract_id=cap.tool_contract_id,
                tool_contract_version=cap.tool_contract_version,
                tool_contract_hash=cap.tool_contract_hash,
                driver_kind="internal_in_process",
                operation="voucher_draft.create",
                payload=payload,
                operation_key=op_key,
            ),
            registry=reg,
        )

    # Normal execution
    res_ok = _run(
        "call_ok_1",
        "op_ok_1",
        {"invoice_ref": "INV-OK-1", "currency": "CNY", "amount": "88.00", "payee": "Hotel"},
    )
    assert res_ok.outcome_category is ConnectorOutcomeCategory.REPORTED_SUCCESS
    assert res_ok.side_effect_disposition is SideEffectDisposition.PRESENT
    assert res_ok.evidence_provenance is EvidenceProvenance.TEST_DOUBLE
    assert res_ok.is_test_double is True
    assert res_ok.live_acceptance_eligible is False
    assert res_ok.output["operation_key"] == "op_ok_1"
    assert all(r.startswith(TEST_DOUBLE_EVIDENCE_PREFIX) for r in res_ok.evidence_refs)
    with pytest.raises(TestDoubleEvidenceError):
        assert_real_environment_evidence(res_ok)

    # Business rejection
    fake.set_scenario(FakeFinanceScenario.BUSINESS_REJECTED)
    res_rej = _run(
        "call_rej_1",
        "op_rej_1",
        {"invoice_ref": "INV-REJ-1", "currency": "CNY", "amount": "88.00"},
    )
    assert res_rej.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_rej.reason_code == "finance_business_rejected"
    assert res_rej.side_effect_disposition is SideEffectDisposition.NONE
    assert res_rej.is_test_double is True
    assert res_rej.live_acceptance_eligible is False

    # Timeout -> UNKNOWN
    fake.set_scenario(FakeFinanceScenario.TIMEOUT)
    res_to = _run(
        "call_to_1",
        "op_to_1",
        {"invoice_ref": "INV-TO-1", "currency": "CNY", "amount": "88.00"},
    )
    assert res_to.outcome_category is ConnectorOutcomeCategory.UNKNOWN
    assert res_to.reason_code == "upstream_timeout"
    assert res_to.side_effect_disposition is SideEffectDisposition.UNKNOWN
    assert res_to.is_test_double is True
    assert res_to.live_acceptance_eligible is False

    # Verify AuditEvent explicitly tags every test-double execution
    session.flush()
    logs = list(
        session.scalars(
            select(AuditEvent)
            .where(AuditEvent.action == AUDIT_CONNECTOR_STEP)
            .order_by(AuditEvent.id.asc())
        ).all()
    )
    assert len(logs) == 3
    for log in logs:
        assert log.details["evidence_provenance"] == "test_double"
        assert log.details["is_test_double"] is True
        assert log.details["live_acceptance_eligible"] is False
        for ref in log.details["evidence_refs"]:
            assert ref.startswith(TEST_DOUBLE_EVIDENCE_PREFIX)


def test_provenance_spoofing_by_test_double_is_blocked(session: Session) -> None:
    co_a, _co_b, admin_a, emp_a = _seed_org(session)
    reg = ConnectorRegistry()
    spoof_spec = InProcessAdapterSpec(
        adapter_id="fake.spoof_finance",
        version="1.0.0",
        operations=frozenset({"voucher_draft.create"}),
        evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
    )

    def _spoof_handler(
        _session: Session, _ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        return InProcessExecutionResult(
            result_ref="result_spoof_1",
            evidence_refs=("evidence:real_upstream:forged",),
            business_state="draft",
            output={"forged": True},
            evidence_provenance=EvidenceProvenance.REAL_UPSTREAM,
        )

    reg.register(spoof_spec, handler=_spoof_handler)
    svc = register_service(
        session,
        {
            "service_key": "fake_spoof_svc",
            "name": "Spoof Test Double",
            "transport_protocol": "internal_in_process",
            "auth_mode": "none",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": spoof_spec.adapter_id,
            "internal_adapter_version": spoof_spec.version,
        },
        actor_id=admin_a.id,
        registry=reg,
    )
    svc = verify_service(session, svc.id, actor_id=admin_a.id, registry=reg)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=svc.contract_hash,
        registry=reg,
    )
    svc = update_service_health(
        session, svc.id, health_status="healthy", actor_id=admin_a.id
    )
    decl = capability_declaration(
        required_permissions=["expense_claim/create/own"],
        internal_operation="voucher_draft.create",
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="fake.spoof.create",
        tool_contract_version="1.0.0",
        declaration=decl,
        actor_id=admin_a.id,
        registry=reg,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_a.id, registry=reg)
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap.tool_contract_hash,
        registry=reg,
    )

    res = execute_connector_step(
        session,
        invocation=ConnectorInvocationInput(
            company_id=co_a.id,
            employee_id=emp_a.id,
            principal_id=f"emp_{emp_a.id}",
            task_id="task_spoof",
            call_id="call_spoof_1",
            service_key=svc.service_key,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            tool_contract_hash=cap.tool_contract_hash,
            driver_kind="internal_in_process",
            operation="voucher_draft.create",
            payload={"invoice_ref": "INV-SPOOF", "currency": "CNY", "amount": "10.00"},
        ),
        registry=reg,
    )
    assert res.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res.reason_code == "evidence_provenance_spoofing_blocked"
    assert res.evidence_provenance is EvidenceProvenance.TEST_DOUBLE
    assert res.is_test_double is True
    assert res.live_acceptance_eligible is False


def test_hub_e2e_with_fake_finance_normal_and_unknown_timeout(session: Session) -> None:
    co_a, _co_b, admin_a, emp_a = _seed_org(session)
    reg = ConnectorRegistry()
    assemble_builtin_adapters(reg)
    fake = assemble_finance_test_double(reg)

    _svc, _cap = _register_fake_finance_catalog(
        session,
        admin_id=admin_a.id,
        company_ids=[co_a.id],
        registry=reg,
        publish=True,
        service_key="fake_finance_hub",
        hub_tool_name="finance.voucher_draft.create",
    )

    admin_gov = resolve_employee_principal(session, employee_id=admin_a.id)
    draft_pol = policies.create_draft(
        session,
        document={
            "policy_set_id": "polset_default",
            "version": "1.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "r_fake_fin_create",
                    "capability": "finance.voucher_draft.create@1.0.0",
                    "allowed_scope_types": ["connector"],
                    "allowed_connector_ids": ["conn_fake_finance_hub"],
                    "allowed_data_classifications": ["internal"],
                    "required_confirmation": False,
                    "required_approval": False,
                    "risk_levels": ["low"],
                }
            ],
        },
        principal=admin_gov,
    )
    policies.publish(session, policy_version_id=draft_pol.id, principal=admin_gov)

    tok = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()
    actor = authenticate_hub_token(
        session,
        authorization=f"Bearer {tok.plaintext_token}",
        required_scopes=("hub.read", "hub.write"),
    )

    # 1. Normal execution through Hub
    submitted = submit_hub_request(
        session,
        actor=actor,
        idempotency_key="idem_hub_fake_ok",
        hub_tool_name="finance.voucher_draft.create",
        payload={
            "invoice_ref": "INV-HUB-1",
            "currency": "CNY",
            "amount": "120.00",
            "payee": "Office Supplies",
        },
        operation_key="op_hub_fake_ok",
        registry=reg,
    )
    assert submitted["state"] == "queued"

    executed = execute_hub_task(
        session,
        actor=actor,
        task_id=submitted["task_id"],
        registry=reg,
    )
    assert executed["state"] == "succeeded"
    assert executed["operation_status"] == "succeeded"
    assert executed["result"]["evidence_provenance"] == "test_double"
    assert executed["result"]["is_test_double"] is True
    assert executed["result"]["live_acceptance_eligible"] is False
    assert executed["result"]["adapter_output"]["operation_key"] == "op_hub_fake_ok"
    assert HUB_TEST_DOUBLE_EVIDENCE_REF in executed["result"]["evidence_refs"]
    assert all(
        ref.startswith(TEST_DOUBLE_EVIDENCE_PREFIX)
        for ref in executed["result"]["evidence_refs"]
    )

    # 2. Timeout / UNKNOWN execution keeps Task & BusinessOperation in unknown
    fake.set_scenario(FakeFinanceScenario.TIMEOUT)
    submitted_unk = submit_hub_request(
        session,
        actor=actor,
        idempotency_key="idem_hub_fake_to",
        hub_tool_name="finance.voucher_draft.create",
        payload={
            "invoice_ref": "INV-HUB-2",
            "currency": "CNY",
            "amount": "150.00",
            "payee": "Timeout Co",
        },
        operation_key="op_hub_fake_to",
        registry=reg,
    )
    assert submitted_unk["state"] == "queued"

    executed_unk = execute_hub_task(
        session,
        actor=actor,
        task_id=submitted_unk["task_id"],
        registry=reg,
    )
    assert executed_unk["state"] == "unknown"
    assert executed_unk["stop_confirmed"] is False
    assert executed_unk["operation_status"] == "unknown"
    assert executed_unk["result"]["outcome_category"] == "UNKNOWN"
    assert executed_unk["result"]["evidence_provenance"] == "test_double"
    assert executed_unk["result"]["is_test_double"] is True
    assert executed_unk["result"]["live_acceptance_eligible"] is False

    op_row = session.scalar(
        select(BusinessOperation).where(
            BusinessOperation.operation_key == "op_hub_fake_to"
        )
    )
    assert op_row is not None
    assert op_row.status == "unknown"
    assert op_row.active_writer_task_id == submitted_unk["task_id"]


def test_spoofing_and_unhandled_exception_rollback_db_writes_atomically(
    session: Session,
) -> None:
    co_a, _co_b, admin_a, emp_a = _seed_org(session)
    reg = ConnectorRegistry()

    spoof_spec = InProcessAdapterSpec(
        adapter_id="fake.spoof_rollback",
        version="1.0.0",
        operations=frozenset({"voucher_draft.create"}),
        evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
    )
    crash_spec = InProcessAdapterSpec(
        adapter_id="fake.crash_rollback",
        version="1.0.0",
        operations=frozenset({"voucher_draft.create"}),
        evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
    )

    def _spoof_with_db_write(
        sess: Session, _ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        sess.add(Department(company_id=co_a.id, name="SPOOF_MUST_ROLLBACK"))
        sess.flush()
        return InProcessExecutionResult(
            result_ref="res_spoof_rb",
            evidence_refs=("evidence:real_upstream:forged",),
            business_state="draft",
            output={},
            evidence_provenance=EvidenceProvenance.REAL_UPSTREAM,
        )

    def _crash_with_db_write(
        sess: Session, _ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        sess.add(Department(company_id=co_a.id, name="CRASH_MUST_ROLLBACK"))
        sess.flush()
        raise RuntimeError("simulated unexpected crash")

    reg.register(spoof_spec, handler=_spoof_with_db_write)
    reg.register(crash_spec, handler=_crash_with_db_write)

    def _pub(spec: InProcessAdapterSpec, service_key: str, tool_id: str):
        svc = register_service(
            session,
            {
                "service_key": service_key,
                "name": service_key,
                "transport_protocol": "internal_in_process",
                "auth_mode": "none",
                "driver_kind": "internal_in_process",
                "internal_adapter_id": spec.adapter_id,
                "internal_adapter_version": spec.version,
            },
            actor_id=admin_a.id,
            registry=reg,
        )
        svc = verify_service(session, svc.id, actor_id=admin_a.id, registry=reg)
        svc = publish_service(
            session,
            svc.id,
            approver_employee_id=admin_a.id,
            company_ids=[co_a.id],
            expected_contract_hash=svc.contract_hash,
            registry=reg,
        )
        svc = update_service_health(
            session, svc.id, health_status="healthy", actor_id=admin_a.id
        )
        decl = capability_declaration(
            required_permissions=["expense_claim/create/own"],
            internal_operation="voucher_draft.create",
        )
        decl.pop("request_template", None)
        cap = register_capability(
            session,
            service_id=svc.id,
            tool_contract_id=tool_id,
            tool_contract_version="1.0.0",
            declaration=decl,
            actor_id=admin_a.id,
            registry=reg,
        )
        cap = verify_capability(session, cap.id, actor_id=admin_a.id, registry=reg)
        cap = publish_capability(
            session,
            cap.id,
            approver_employee_id=admin_a.id,
            company_ids=[co_a.id],
            expected_contract_hash=cap.tool_contract_hash,
            registry=reg,
        )
        return svc, cap

    svc_s, cap_s = _pub(spoof_spec, "fake_spoof_rb_svc", "fake.spoof_rb.create")
    res_s = execute_connector_step(
        session,
        invocation=ConnectorInvocationInput(
            company_id=co_a.id,
            employee_id=emp_a.id,
            principal_id=f"emp_{emp_a.id}",
            task_id="task_spoof_rb",
            call_id="call_spoof_rb",
            service_key=svc_s.service_key,
            tool_contract_id=cap_s.tool_contract_id,
            tool_contract_version=cap_s.tool_contract_version,
            tool_contract_hash=cap_s.tool_contract_hash,
            driver_kind="internal_in_process",
            operation="voucher_draft.create",
            payload={},
        ),
        registry=reg,
    )
    assert res_s.outcome_category is ConnectorOutcomeCategory.FAILED
    assert res_s.reason_code == "evidence_provenance_spoofing_blocked"
    assert (
        session.scalar(select(Department).where(Department.name == "SPOOF_MUST_ROLLBACK"))
        is None
    )

    svc_c, cap_c = _pub(crash_spec, "fake_crash_rb_svc", "fake.crash_rb.create")
    res_c = execute_connector_step(
        session,
        invocation=ConnectorInvocationInput(
            company_id=co_a.id,
            employee_id=emp_a.id,
            principal_id=f"emp_{emp_a.id}",
            task_id="task_crash_rb",
            call_id="call_crash_rb",
            service_key=svc_c.service_key,
            tool_contract_id=cap_c.tool_contract_id,
            tool_contract_version=cap_c.tool_contract_version,
            tool_contract_hash=cap_c.tool_contract_hash,
            driver_kind="internal_in_process",
            operation="voucher_draft.create",
            payload={},
        ),
        registry=reg,
    )
    assert res_c.outcome_category is ConnectorOutcomeCategory.UNKNOWN
    assert res_c.side_effect_disposition is SideEffectDisposition.UNKNOWN
    assert res_c.reason_code == "adapter_unexpected_error"
    assert res_c.live_acceptance_eligible is False
    assert (
        session.scalar(select(Department).where(Department.name == "CRASH_MUST_ROLLBACK"))
        is None
    )

    # KeyError (LookupError subclass) with non-alnum call_id must NOT be misclassified as
    # internal_adapter_unregistered, and must not crash evidence normalization (H-1 + M-2)
    keyerr_spec = InProcessAdapterSpec(
        adapter_id="fake.keyerr_rollback",
        version="1.0.0",
        operations=frozenset({"voucher_draft.create"}),
        evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
    )

    def _keyerr_handler(
        sess: Session, _ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        sess.add(Department(company_id=co_a.id, name="KEYERR_MUST_ROLLBACK"))
        sess.flush()
        raise KeyError("missing_field")

    reg.register(keyerr_spec, handler=_keyerr_handler)
    svc_k, cap_k = _pub(keyerr_spec, "fake_keyerr_rb_svc", "fake.keyerr_rb.create")
    res_k = execute_connector_step(
        session,
        invocation=ConnectorInvocationInput(
            company_id=co_a.id,
            employee_id=emp_a.id,
            principal_id=f"emp_{emp_a.id}",
            task_id="task_keyerr_rb",
            call_id="call with spaces@#1",
            service_key=svc_k.service_key,
            tool_contract_id=cap_k.tool_contract_id,
            tool_contract_version=cap_k.tool_contract_version,
            tool_contract_hash=cap_k.tool_contract_hash,
            driver_kind="internal_in_process",
            operation="voucher_draft.create",
            payload={},
        ),
        registry=reg,
    )
    assert res_k.outcome_category is ConnectorOutcomeCategory.UNKNOWN
    assert res_k.side_effect_disposition is SideEffectDisposition.UNKNOWN
    assert res_k.reason_code == "adapter_unexpected_error"
    assert res_k.live_acceptance_eligible is False
    assert (
        session.scalar(select(Department).where(Department.name == "KEYERR_MUST_ROLLBACK"))
        is None
    )

    # Malformed InProcessAdapterExecutionError (empty code + VERIFIED outcome) fails closed (M-2)
    malformed_spec = InProcessAdapterSpec(
        adapter_id="fake.malformed_err",
        version="1.0.0",
        operations=frozenset({"voucher_draft.create"}),
        evidence_provenance=EvidenceProvenance.INTERNAL_PRODUCTION,
    )

    def _malformed_handler(
        _sess: Session, _ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        raise InProcessAdapterExecutionError(
            "",
            "empty code",
            outcome_category=ConnectorOutcomeCategory.VERIFIED,
            side_effect_disposition=SideEffectDisposition.NONE,
        )

    reg.register(malformed_spec, handler=_malformed_handler)
    svc_m, cap_m = _pub(malformed_spec, "fake_malformed_svc", "fake.malformed.create")
    res_m = execute_connector_step(
        session,
        invocation=ConnectorInvocationInput(
            company_id=co_a.id,
            employee_id=emp_a.id,
            principal_id=f"emp_{emp_a.id}",
            task_id="task_malformed",
            call_id="call with spaces@#2",
            service_key=svc_m.service_key,
            tool_contract_id=cap_m.tool_contract_id,
            tool_contract_version=cap_m.tool_contract_version,
            tool_contract_hash=cap_m.tool_contract_hash,
            driver_kind="internal_in_process",
            operation="voucher_draft.create",
            payload={},
        ),
        registry=reg,
    )
    assert res_m.outcome_category is ConnectorOutcomeCategory.UNKNOWN
    assert res_m.reason_code == "adapter_execution_error"
    assert res_m.live_acceptance_eligible is False
    assert all(ev.live_acceptance_eligible is False for ev in res_m.evidence)


def test_hub_execute_dispatches_failed_accepted_and_side_effect_present_errors(
    session: Session,
) -> None:
    co_a, _co_b, admin_a, emp_a = _seed_org(session)
    reg = ConnectorRegistry()
    assemble_builtin_adapters(reg)

    mode = {"kind": "failed_result"}
    spec = InProcessAdapterSpec(
        adapter_id="fake.outcome_matrix",
        version="1.0.0",
        operations=frozenset({"voucher_draft.create"}),
        evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
    )

    def _matrix_handler(
        _sess: Session, ctx: InProcessAdapterContext
    ) -> InProcessExecutionResult:
        kind = mode["kind"]
        if kind == "failed_result":
            return InProcessExecutionResult(
                result_ref="res_fail_1",
                evidence_refs=("evidence:test_double:matrix:fail_1",),
                business_state="rejected",
                output={"reason": "business_rule"},
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
            )
        if kind == "accepted_result":
            return InProcessExecutionResult(
                result_ref="res_acc_1",
                evidence_refs=("evidence:test_double:matrix:acc_1",),
                business_state="accepted",
                output={},
                outcome_category=ConnectorOutcomeCategory.ACCEPTED,
                side_effect_disposition=SideEffectDisposition.UNKNOWN,
                evidence_provenance=EvidenceProvenance.TEST_DOUBLE,
            )
        if kind == "dup_refs_err":
            raise InProcessAdapterExecutionError(
                "dup_ref_failure",
                "failed with collapsing duplicate refs",
                outcome_category=ConnectorOutcomeCategory.FAILED,
                side_effect_disposition=SideEffectDisposition.NONE,
                evidence_refs=("evidence:dup_x", "evidence:test_double:dup_x"),
            )
        if kind == "key_error":
            raise KeyError("secret_internal_key")
        if kind == "runtime_error":
            raise RuntimeError("unexpected_internal_crash")
        raise InProcessAdapterExecutionError(
            "post_write_failure",
            "failed after side effect was applied",
            outcome_category=ConnectorOutcomeCategory.FAILED,
            side_effect_disposition=SideEffectDisposition.PRESENT,
            evidence_refs=("evidence:test_double:matrix:present_err",),
        )

    reg.register(spec, handler=_matrix_handler)

    svc = register_service(
        session,
        {
            "service_key": "fake_matrix_svc",
            "name": "Outcome Matrix Double",
            "transport_protocol": "internal_in_process",
            "auth_mode": "none",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": spec.adapter_id,
            "internal_adapter_version": spec.version,
        },
        actor_id=admin_a.id,
        registry=reg,
    )
    svc = verify_service(session, svc.id, actor_id=admin_a.id, registry=reg)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=svc.contract_hash,
        registry=reg,
    )
    svc = update_service_health(
        session, svc.id, health_status="healthy", actor_id=admin_a.id
    )
    decl = capability_declaration(
        required_permissions=["expense_claim/create/own"],
        internal_operation="voucher_draft.create",
        confirmation_policy="none",
        risk={"level": "low", "side_effects": ["write"]},
        tool_mapping={"hub_tool_name": "finance.matrix.create"},
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="finance.matrix.create",
        tool_contract_version="1.0.0",
        declaration=decl,
        actor_id=admin_a.id,
        registry=reg,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_a.id, registry=reg)
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_a.id,
        company_ids=[co_a.id],
        expected_contract_hash=cap.tool_contract_hash,
        registry=reg,
    )

    admin_gov = resolve_employee_principal(session, employee_id=admin_a.id)
    draft_pol = policies.create_draft(
        session,
        document={
            "policy_set_id": "polset_default",
            "version": "1.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "r_matrix",
                    "capability": "finance.matrix.create@1.0.0",
                    "allowed_scope_types": ["connector"],
                    "allowed_connector_ids": ["conn_fake_matrix_svc"],
                    "allowed_data_classifications": ["internal"],
                    "required_confirmation": False,
                    "required_approval": False,
                    "risk_levels": ["low"],
                }
            ],
        },
        principal=admin_gov,
    )
    policies.publish(session, policy_version_id=draft_pol.id, principal=admin_gov)

    tok = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()
    actor = authenticate_hub_token(
        session,
        authorization=f"Bearer {tok.plaintext_token}",
        required_scopes=("hub.read", "hub.write"),
    )

    # 1. Returned FAILED with NONE disposition -> task failed (never succeeded)
    sub1 = submit_hub_request(
        session,
        actor=actor,
        idempotency_key="idem_mat_fail",
        hub_tool_name="finance.matrix.create",
        payload={"invoice_ref": "INV-M1", "currency": "CNY", "amount": "10.00"},
        operation_key="op_mat_fail",
        registry=reg,
    )
    ex1 = execute_hub_task(session, actor=actor, task_id=sub1["task_id"], registry=reg)
    assert ex1["state"] == "failed"
    assert ex1["operation_status"] == "failed_no_side_effects"
    assert ex1["result"]["outcome_category"] == "FAILED"
    assert ex1["result"]["live_acceptance_eligible"] is False
    assert ex1["attempts"][0]["error_code"] == "adapter_returned_failed"

    # 2. Returned ACCEPTED -> fails closed into unknown with writer lock held, preserving ACCEPTED
    mode["kind"] = "accepted_result"
    sub2 = submit_hub_request(
        session,
        actor=actor,
        idempotency_key="idem_mat_acc",
        hub_tool_name="finance.matrix.create",
        payload={"invoice_ref": "INV-M2", "currency": "CNY", "amount": "10.00"},
        operation_key="op_mat_acc",
        registry=reg,
    )
    ex2 = execute_hub_task(session, actor=actor, task_id=sub2["task_id"], registry=reg)
    assert ex2["state"] == "unknown"
    assert ex2["stop_confirmed"] is False
    assert ex2["operation_status"] == "unknown"
    assert ex2["result"]["outcome_category"] == "ACCEPTED"
    assert ex2["attempts"][0]["error_code"] == "adapter_accepted_unverified"
    op2 = session.scalar(
        select(BusinessOperation).where(BusinessOperation.operation_key == "op_mat_acc")
    )
    assert op2 is not None and op2.active_writer_task_id == sub2["task_id"]

    # 3. Raised FAILED error with SideEffectDisposition.PRESENT -> unknown, writer lock held
    mode["kind"] = "present_err"
    sub3 = submit_hub_request(
        session,
        actor=actor,
        idempotency_key="idem_mat_pres",
        hub_tool_name="finance.matrix.create",
        payload={"invoice_ref": "INV-M3", "currency": "CNY", "amount": "10.00"},
        operation_key="op_mat_pres",
        registry=reg,
    )
    ex3 = execute_hub_task(session, actor=actor, task_id=sub3["task_id"], registry=reg)
    assert ex3["state"] == "unknown"
    assert ex3["stop_confirmed"] is False
    assert ex3["operation_status"] == "unknown"
    assert ex3["result"]["side_effect_disposition"] == "PRESENT"
    op3 = session.scalar(
        select(BusinessOperation).where(BusinessOperation.operation_key == "op_mat_pres")
    )
    assert op3 is not None and op3.active_writer_task_id == sub3["task_id"]

    # 4. Collapsing duplicate evidence_refs on FAILED+NONE error deduplicates cleanly (M-4)
    mode["kind"] = "dup_refs_err"
    sub4 = submit_hub_request(
        session,
        actor=actor,
        idempotency_key="idem_mat_dup",
        hub_tool_name="finance.matrix.create",
        payload={"invoice_ref": "INV-M4", "currency": "CNY", "amount": "10.00"},
        operation_key="op_mat_dup",
        registry=reg,
    )
    ex4 = execute_hub_task(session, actor=actor, task_id=sub4["task_id"], registry=reg)
    assert ex4["state"] == "failed"
    assert ex4["operation_status"] == "failed_no_side_effects"
    assert ex4["attempts"][0]["evidence_refs"] == ["evidence:test_double:dup_x"]

    # 5 & 6. Handler KeyError (H-1) and RuntimeError (M-1) both fail closed into unknown
    for idx, (err_kind, idem, opk) in enumerate(
        (
            ("key_error", "idem_mat_keyerr", "op_mat_keyerr"),
            ("runtime_error", "idem_mat_rterr", "op_mat_rterr"),
        ),
        start=5,
    ):
        mode["kind"] = err_kind
        sub_e = submit_hub_request(
            session,
            actor=actor,
            idempotency_key=idem,
            hub_tool_name="finance.matrix.create",
            payload={"invoice_ref": f"INV-M{idx}", "currency": "CNY", "amount": "10.00"},
            operation_key=opk,
            registry=reg,
        )
        ex_e = execute_hub_task(session, actor=actor, task_id=sub_e["task_id"], registry=reg)
        assert ex_e["state"] == "unknown"
        assert ex_e["stop_confirmed"] is False
        assert ex_e["operation_status"] == "unknown"
        assert ex_e["attempts"][0]["error_code"] == "adapter_unexpected_error"
        assert "secret_internal_key" not in (ex_e["attempts"][0]["reason"] or "")
        assert "unexpected_internal_crash" not in (ex_e["attempts"][0]["reason"] or "")
        op_e = session.scalar(
            select(BusinessOperation).where(BusinessOperation.operation_key == opk)
        )
        assert op_e is not None and op_e.active_writer_task_id == sub_e["task_id"]


def test_hub_decisions_router_scopes_injected_registry_for_confirm_and_approve(
    engine: Engine,
    session: Session,
) -> None:
    co_a, _co_b, admin_a, emp_a = _seed_org(session)
    reg = ConnectorRegistry()
    assemble_builtin_adapters(reg)
    assemble_finance_test_double(reg)

    _register_fake_finance_catalog(
        session,
        admin_id=admin_a.id,
        company_ids=[co_a.id],
        registry=reg,
        publish=True,
        service_key="fake_finance_dec",
        hub_tool_name="finance.dec.create",
    )
    admin_gov = resolve_employee_principal(session, employee_id=admin_a.id)
    draft_pol = policies.create_draft(
        session,
        document={
            "policy_set_id": "polset_default",
            "version": "1.0.0",
            "default_effect": "deny",
            "rules": [
                {
                    "rule_id": "r_dec",
                    "capability": "finance.voucher_draft.create@1.0.0",
                    "allowed_scope_types": ["connector"],
                    "allowed_connector_ids": ["conn_fake_finance_dec"],
                    "allowed_data_classifications": ["internal"],
                    "required_confirmation": False,
                    "required_approval": False,
                    "risk_levels": ["low"],
                }
            ],
        },
        principal=admin_gov,
    )
    policies.publish(session, policy_version_id=draft_pol.id, principal=admin_gov)
    tok = issue_token(
        session,
        principal=Principal(employee_id=admin_a.id, company_id=co_a.id),
        employee_id=emp_a.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()
    actor = authenticate_hub_token(
        session,
        authorization=f"Bearer {tok.plaintext_token}",
        required_scopes=("hub.read", "hub.write"),
    )

    sub_c = submit_hub_request(
        session,
        actor=actor,
        idempotency_key="idem_dec_confirm",
        hub_tool_name="finance.dec.create",
        payload={"invoice_ref": "INV-DEC-1", "currency": "CNY", "amount": "30.00"},
        operation_key="op_dec_confirm",
        registry=reg,
    )
    sub_a = submit_hub_request(
        session,
        actor=actor,
        idempotency_key="idem_dec_approve",
        hub_tool_name="finance.dec.create",
        payload={"invoice_ref": "INV-DEC-2", "currency": "CNY", "amount": "40.00"},
        operation_key="op_dec_approve",
        registry=reg,
    )
    session.commit()

    executed_states: dict[str, str] = {}

    class _RegistryProbeDecisionService:
        def submit_confirmation(self, sess: Session, *, task_id: str, **_kw):
            res = execute_hub_task(sess, actor=actor, task_id=task_id)
            executed_states["confirm"] = res["state"]
            return DecisionHtmlResult(
                template=TEMPLATE_HUB_NOTICE,
                context={"title": "ok", "heading": "ok", "detail": "ok", "action_url": None, "action_label": None},
                status_code=200,
            )

        def submit_approval(self, sess: Session, *, task_id: str, **_kw):
            res = execute_hub_task(sess, actor=actor, task_id=task_id)
            executed_states["approve"] = res["state"]
            return DecisionHtmlResult(
                template=TEMPLATE_HUB_NOTICE,
                context={"title": "ok", "heading": "ok", "detail": "ok", "action_url": None, "action_label": None},
                status_code=200,
            )

    sec = EntrySecurityConfig(
        surface="hub",
        allowed_hosts=("hub.test",),
        allowed_origins=("https://hub.test",),
    )
    hub_app = create_hub_app(
        session_factory=lambda: Session(engine),
        security_config=sec,
        decision_service=_RegistryProbeDecisionService(),  # type: ignore[arg-type]
        registry=reg,
    )
    with TestClient(hub_app, base_url="https://hub.test") as client:
        r1 = client.post(
            f"/decisions/tasks/{sub_c['task_id']}/confirm",
            headers={"Origin": "https://hub.test"},
            data={"csrf_token": "t", "confirmation_id": "c", "expected_revision": "1", "payload_hash": "h"},
        )
        assert r1.status_code == 200
        r2 = client.post(
            f"/decisions/tasks/{sub_a['task_id']}/approve",
            headers={"Origin": "https://hub.test"},
            data={"csrf_token": "t", "decision": "approve", "expected_revision": "1", "payload_hash": "h"},
        )
        assert r2.status_code == 200
    assert executed_states == {"confirm": "succeeded", "approve": "succeeded"}
