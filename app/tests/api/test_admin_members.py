"""Tests for platform console navigation, member lifecycle, departments, Hub tokens,
and cross-company isolation (Issue #210).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.db.models.organization import Company, Department, Employee
from app.governance.models import (
    ExecutionGrant,
    GovernanceDecisionRecord,
    GovernanceDelegation,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeChannelBinding, EmployeeRole, HubToken, Role
from app.tasks.models import Task, TaskLease
from app.tests.api.conftest import TOKEN_ENV, World


@pytest.fixture(autouse=True)
def _cleanup_governance_and_token_tables(
    engine: Engine, world: World
) -> Iterator[None]:
    """Truncate tables with RESTRICT FKs or BEFORE DELETE triggers before ``world`` teardown."""
    yield
    with Session(engine) as session:
        session.execute(
            text(
                "TRUNCATE TABLE "
                "task_events, task_leases, tasks, "
                "execution_grants, governance_decisions, governance_delegations, "
                "hub_tokens, employee_channel_bindings "
                "CASCADE"
            )
        )
        session.commit()


@pytest.fixture()
def admin_client(
    api_token: str, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    monkeypatch.setenv(TOKEN_ENV, api_token)
    from app.api.app import create_app

    with TestClient(
        create_app(), base_url="http://127.0.0.1:8000", follow_redirects=False
    ) as test_client:
        yield test_client


def _login(
    client: TestClient, employee_no: str, *, token: str = "w1-11-test-internal-token"
) -> None:
    response = client.post(
        "/admin/login", data={"token": token, "employee_no": employee_no}
    )
    assert response.status_code == 303, response.text


def _audit_actions(engine: Engine, action: str) -> list[AuditEvent]:
    with Session(engine) as session:
        return list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.action == action)
                .order_by(AuditEvent.id)
            )
        )


def _create_second_company(engine: Engine) -> tuple[int, int, str]:
    """Create a second company with its own sysadmin employee."""
    with Session(engine) as session:
        other_company = Company(name="Other Corp", status="active")
        session.add(other_company)
        session.flush()
        other_admin = Employee(
            company_id=other_company.id,
            employee_no="OTHER-ADM-01",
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


# --- 1. Platform console navigation & RBAC -----------------------------------


def test_platform_console_dashboard_and_rbac(
    admin_client: TestClient, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)
    resp = admin_client.get("/admin")
    assert resp.status_code == 200
    assert resp.headers.get("cache-control") == "no-store, max-age=0"
    assert resp.headers.get("referrer-policy") == "no-referrer"
    assert "AgentMgr 控制台" in resp.text
    assert "在职成员" in resp.text
    assert "有效 Hub 令牌" in resp.text
    assert "/admin/departments" in resp.text
    assert "/admin/tokens" in resp.text

    # Ordinary employee cannot access member/department/token management
    admin_client.cookies.clear()
    _login(admin_client, world.claimant.employee_no)
    for path in ("/admin/employees", "/admin/departments", "/admin/tokens"):
        denied = admin_client.get(path)
        assert denied.status_code == 403, path
        assert "无权限" in denied.text


# --- 2. Create member, uniqueness & SoD --------------------------------------


def test_create_member_uniqueness_and_sod(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)

    # Create valid member
    resp = admin_client.post(
        "/admin/employees/create",
        data={
            "employee_no": "E-NEW-100",
            "department_id": "",
            "manager_id": str(world.manager.id),
            "roles": ["employee"],
        },
    )
    assert resp.status_code == 303

    with Session(engine) as session:
        emp = session.scalar(
            select(Employee).where(
                Employee.company_id == world.company.id,
                Employee.employee_no == "E-NEW-100",
            )
        )
        assert emp is not None
        assert emp.status == "active"
        assert emp.manager_id == world.manager.id
        # No implicit Hub token or channel binding
        assert (
            session.scalar(
                select(HubToken).where(HubToken.employee_id == emp.id)
            )
            is None
        )
        assert (
            session.scalar(
                select(EmployeeChannelBinding).where(
                    EmployeeChannelBinding.employee_id == emp.id
                )
            )
            is None
        )

    assert _audit_actions(engine, "identity.member.created")

    # Case-insensitive duplicate rejected with 409
    dup = admin_client.post(
        "/admin/employees/create",
        data={"employee_no": "e-new-100", "roles": ["employee"]},
    )
    assert dup.status_code == 409
    assert "已存在" in dup.text

    # SoD conflicts rejected with 409
    for conflict_roles in (
        ["sysadmin", "manager"],
        ["sysadmin", "warehouse"],
        ["auditor", "employee"],
    ):
        sod = admin_client.post(
            "/admin/employees/create",
            data={"employee_no": "E-SOD-01", "roles": conflict_roles},
        )
        assert sod.status_code == 409, conflict_roles
        assert "职责分离" in sod.text


# --- 3. Batch import precheck & commit ---------------------------------------


def test_batch_import_precheck_and_commit(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)

    # Create a department first
    dept_resp = admin_client.post(
        "/admin/departments/create", data={"name": "平台工程部", "parent_id": ""}
    )
    assert dept_resp.status_code == 303

    csv_payload = "\n".join(
        [
            "employee_no,department_name,manager_employee_no,roles",
            "E-IMP-01,平台工程部,,manager",
            "E-IMP-02,平台工程部,E-IMP-01,employee",
            f"{world.claimant.employee_no},平台工程部,,employee",  # duplicate
            "E-IMP-BAD,不存在部门,,sysadmin;manager",  # bad dept + SoD
            "E-IMP-DEP,平台工程部,E-IMP-BAD,employee",  # depends on invalid row
        ]
    )
    pre = admin_client.post(
        "/admin/employees/import/precheck", data={"csv_text": csv_payload}
    )
    assert pre.status_code == 200
    assert "通过 2 行 / 异常 3 行" in pre.text

    # Malformed non-dict JSON payload must return 422, not 500
    bad_json = admin_client.post(
        "/admin/employees/import/commit",
        data={"rows_json": "[1, 2, 3]", "mode": "all_or_nothing"},
    )
    assert bad_json.status_code == 422

    rows = [
        {
            "employee_no": "E-IMP-01",
            "department_name": "平台工程部",
            "manager_employee_no": "",
            "roles": "manager",
        },
        {
            "employee_no": "E-IMP-02",
            "department_name": "平台工程部",
            "manager_employee_no": "E-IMP-01",
            "roles": "employee",
        },
        {
            "employee_no": "E-IMP-BAD",
            "department_name": "不存在部门",
            "manager_employee_no": "",
            "roles": "employee",
        },
        {
            "employee_no": "E-IMP-DEP",
            "department_name": "平台工程部",
            "manager_employee_no": "E-IMP-BAD",
            "roles": "employee",
        },
    ]

    # all_or_nothing must reject when any row has error
    reject_all = admin_client.post(
        "/admin/employees/import/commit",
        data={"rows_json": json.dumps(rows), "mode": "all_or_nothing"},
    )
    assert reject_all.status_code == 422

    # skip_invalid commits valid rows, links intra-batch manager, and skips E-IMP-DEP
    ok = admin_client.post(
        "/admin/employees/import/commit",
        data={"rows_json": json.dumps(rows), "mode": "skip_invalid"},
    )
    assert ok.status_code == 303

    with Session(engine) as session:
        e1 = session.scalar(
            select(Employee).where(
                Employee.company_id == world.company.id,
                Employee.employee_no == "E-IMP-01",
            )
        )
        e2 = session.scalar(
            select(Employee).where(
                Employee.company_id == world.company.id,
                Employee.employee_no == "E-IMP-02",
            )
        )
        dep = session.scalar(
            select(Employee).where(
                Employee.company_id == world.company.id,
                Employee.employee_no == "E-IMP-DEP",
            )
        )
        assert e1 is not None and e2 is not None
        assert e2.manager_id == e1.id
        assert dep is None

    assert _audit_actions(engine, "identity.member.batch_imported")


# --- 4. Edit/transfer, manager cycle & last-sysadmin protection --------------


def test_edit_manager_cycle_and_last_sysadmin_protection(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)

    # world.claimant reports to world.manager; setting world.manager's manager to
    # world.claimant creates a cycle and must be rejected (409).
    cycle = admin_client.post(
        f"/admin/employees/{world.manager.id}/edit",
        data={
            "department_id": "",
            "manager_id": str(world.claimant.id),
            "update_roles": "0",
        },
    )
    assert cycle.status_code == 409
    assert "环路" in cycle.text

    # Cannot self-demote sysadmin role via quick role endpoint
    self_demote = admin_client.post(
        f"/admin/employees/{world.sysadmin.id}/roles",
        data={"role": "sysadmin", "action": "revoke"},
    )
    assert self_demote.status_code == 409

    # Cannot self-disable
    self_disable = admin_client.post(
        f"/admin/employees/{world.sysadmin.id}/disable",
        data={"reason": "test"},
    )
    assert self_disable.status_code == 409


# --- 5. Disable (atomic revocation) & Restore (no revival) -------------------


def test_disable_revokes_credentials_and_restore_does_not_revive(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)
    now = datetime.now(UTC)

    # Seed active HubToken, active ChannelBinding, active Delegation,
    # active ExecutionGrant, expired ExecutionGrant + queued Task with lease.
    with Session(engine) as session:
        admin_principal = Principal(
            employee_id=world.sysadmin.id, company_id=world.company.id
        )
        issued = issue_token(
            session,
            principal=admin_principal,
            employee_id=world.claimant.id,
            scopes=["hub.read"],
            ttl=3600,
            now=now,
        )
        token_id = issued.token_id

        binding = EmployeeChannelBinding(
            employee_id=world.claimant.id,
            channel_type="nextcloud",
            external_user_id="nc-disable-test-01",
            status="active",
            verified_at=now,
        )
        session.add(binding)

        dlg = GovernanceDelegation(
            company_id=world.company.id,
            delegator_employee_id=world.manager.id,
            delegatee_employee_id=world.claimant.id,
            capabilities=["expense.read@1.0.0"],
            resource_scope={},
            policy_version="1.0.0",
            starts_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(hours=2),
            status="active",
        )
        session.add(dlg)

        sha = "sha256:" + "a" * 64
        dec = GovernanceDecisionRecord(
            company_id=world.company.id,
            decision_id="gdec_disable_test_01",
            decision_revision=1,
            decision_hash=sha,
            decision_purpose="initial_execution",
            correlation_id="corr_disable_test_01",
            task_id="task_disable_test_01",
            task_revision=1,
            principal_type="person",
            principal_id=f"prin_emp_{world.claimant.id}",
            decision_type="allow",
            reason_codes=["ok"],
            constraints={},
            document={},
            request_hash=sha,
            evaluated_at=now,
            expires_at=now + timedelta(hours=1),
        )
        session.add(dec)
        session.flush()

        grant = ExecutionGrant(
            company_id=world.company.id,
            grant_id="grnt_disable_test_01",
            idempotency_key="idem_grnt_disable_01",
            decision_id=dec.decision_id,
            decision_revision=1,
            decision_hash=sha,
            decision_purpose="initial_execution",
            decision_type="allow",
            correlation_id="corr_disable_test_01",
            task_id="task_disable_test_01",
            task_revision=1,
            task_idempotency_key="idem_task_disable_01",
            subject_type="person",
            subject_id=f"prin_emp_{world.claimant.id}",
            subject_employee_id=world.claimant.id,
            execution_mode="advisory",
            capabilities=["expense.read@1.0.0"],
            resource_scope={},
            policy_set_id="polset_default",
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
        session.add(grant)
        session.flush()

        queued_task = Task(
            company_id=world.company.id,
            task_id="task_disable_test_01",
            idempotency_key="idem_task_disable_01",
            request_hash=sha,
            correlation_id="corr_disable_test_01",
            requester_principal_id=f"prin_emp_{world.claimant.id}",
            requester_employee_id=world.claimant.id,
            owner_principal_id=f"prin_emp_{world.claimant.id}",
            owner_employee_id=world.claimant.id,
            owner_account_status="active",
            state="queued",
            state_revision=1,
            attempt=0,
            record_completeness="complete",
            grant_id=grant.grant_id,
            grant_status="active",
        )
        session.add(queued_task)
        session.flush()

        lease = TaskLease(
            task_id=queued_task.task_id,
            worker_id="worker-test-1",
            fencing_token=1,
            acquired_at=now - timedelta(seconds=10),
            lease_expires_at=now + timedelta(minutes=5),
            released_at=None,
        )
        session.add(lease)
        session.commit()
        binding_id = binding.id
        dlg_id = dlg.id
        grant_pk = grant.id
        task_pk = queued_task.id
        lease_pk = lease.id

    # Disable member
    dis = admin_client.post(
        f"/admin/employees/{world.claimant.id}/disable",
        data={"reason": "leave_of_absence"},
    )
    assert dis.status_code == 303

    with Session(engine) as session:
        emp = session.get(Employee, world.claimant.id)
        assert emp is not None and emp.status == "inactive"
        tok = session.get(HubToken, token_id)
        assert tok is not None and tok.revoked_at is not None
        bnd = session.get(EmployeeChannelBinding, binding_id)
        assert bnd is not None and bnd.status == "revoked"
        d_row = session.get(GovernanceDelegation, dlg_id)
        assert d_row is not None and d_row.status == "revoked"
        g_row = session.get(ExecutionGrant, grant_pk)
        assert g_row is not None and g_row.status == "revoked" and g_row.usable is False
        t_row = session.get(Task, task_pk)
        assert t_row is not None and t_row.state == "cancelled" and t_row.stop_confirmed
        assert t_row.grant_status == "revoked"
        l_row = session.get(TaskLease, lease_pk)
        assert l_row is not None and l_row.released_at is not None

    assert _audit_actions(engine, "governance.grant.revoked")

    # Restore member: status becomes active, but NOTHING revoked is revived!
    res = admin_client.post(
        f"/admin/employees/{world.claimant.id}/restore",
        data={"reason": "returned"},
    )
    assert res.status_code == 303

    with Session(engine) as session:
        emp = session.get(Employee, world.claimant.id)
        assert emp is not None and emp.status == "active"
        tok = session.get(HubToken, token_id)
        assert tok is not None and tok.revoked_at is not None
        bnd = session.get(EmployeeChannelBinding, binding_id)
        assert bnd is not None and bnd.status == "revoked"
        d_row = session.get(GovernanceDelegation, dlg_id)
        assert d_row is not None and d_row.status == "revoked"
        g_row = session.get(ExecutionGrant, grant_pk)
        assert g_row is not None and g_row.status == "revoked"

    assert _audit_actions(engine, "identity.member.disabled")
    assert _audit_actions(engine, "identity.member.restored")


# --- 6. Handover & logical removal (status='left') ---------------------------


def test_handover_and_logical_remove(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)

    # Impact page shows world.claimant as direct report of world.manager
    impact_page = admin_client.get(f"/admin/employees/{world.manager.id}/remove")
    assert impact_page.status_code == 200
    assert world.claimant.employee_no in impact_page.text

    # Missing handover_manager_id when direct reports exist -> 422
    no_handover = admin_client.post(
        f"/admin/employees/{world.manager.id}/remove",
        data={
            "confirm_employee_no": world.manager.employee_no,
            "reason": "resigned",
            "handover_manager_id": "",
        },
    )
    assert no_handover.status_code == 422
    assert "接任主管" in no_handover.text

    # Wrong confirm_employee_no -> 422
    bad_confirm = admin_client.post(
        f"/admin/employees/{world.manager.id}/remove",
        data={
            "confirm_employee_no": "WRONG-NO",
            "reason": "resigned",
            "handover_manager_id": str(world.finance_lead.id),
        },
    )
    assert bad_confirm.status_code == 422

    # Valid handover + logical removal -> 303
    ok = admin_client.post(
        f"/admin/employees/{world.manager.id}/remove",
        data={
            "confirm_employee_no": world.manager.employee_no,
            "reason": "resigned_handover_done",
            "handover_manager_id": str(world.finance_lead.id),
        },
    )
    assert ok.status_code == 303

    with Session(engine) as session:
        mgr = session.get(Employee, world.manager.id)
        assert mgr is not None and mgr.status == "left"  # not physically deleted
        rep = session.get(Employee, world.claimant.id)
        assert rep is not None and rep.manager_id == world.finance_lead.id

    # Cannot restore a left member -> 409
    restore_left = admin_client.post(
        f"/admin/employees/{world.manager.id}/restore", data={"reason": "try"}
    )
    assert restore_left.status_code == 409

    # Cannot reuse employee_no of a left member -> 409
    reuse = admin_client.post(
        "/admin/employees/create",
        data={"employee_no": world.manager.employee_no},
    )
    assert reuse.status_code == 409

    assert _audit_actions(engine, "identity.member.removed")


# --- 7. Department CRUD, cycle check & empty-only delete ---------------------


def test_department_crud_cycle_and_empty_delete(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)

    assert (
        admin_client.post(
            "/admin/departments/create", data={"name": "总部", "parent_id": ""}
        ).status_code
        == 303
    )
    with Session(engine) as session:
        root = session.scalar(
            select(Department).where(
                Department.company_id == world.company.id, Department.name == "总部"
            )
        )
        assert root is not None
        root_id = root.id

    assert (
        admin_client.post(
            "/admin/departments/create",
            data={"name": "研发部", "parent_id": str(root_id)},
        ).status_code
        == 303
    )
    with Session(engine) as session:
        child = session.scalar(
            select(Department).where(
                Department.company_id == world.company.id, Department.name == "研发部"
            )
        )
        assert child is not None
        child_id = child.id

    # Reparent root under child -> cycle 409
    cyc = admin_client.post(
        f"/admin/departments/{root_id}/edit",
        data={"name": "总部", "parent_id": str(child_id)},
    )
    assert cyc.status_code == 409
    assert "循环" in cyc.text

    # Delete root with child department -> 409
    del_parent = admin_client.post(f"/admin/departments/{root_id}/delete")
    assert del_parent.status_code == 409

    # Assign member to child, then try deleting child -> 409
    assert (
        admin_client.post(
            f"/admin/employees/{world.claimant.id}/edit",
            data={
                "department_id": str(child_id),
                "manager_id": str(world.manager.id),
                "update_roles": "0",
            },
        ).status_code
        == 303
    )
    del_nonempty = admin_client.post(f"/admin/departments/{child_id}/delete")
    assert del_nonempty.status_code == 409

    # Clear member from child, then delete child -> 303
    assert (
        admin_client.post(
            f"/admin/employees/{world.claimant.id}/edit",
            data={
                "department_id": "",
                "manager_id": str(world.manager.id),
                "update_roles": "0",
            },
        ).status_code
        == 303
    )
    assert (
        admin_client.post(f"/admin/departments/{child_id}/delete").status_code == 303
    )
    assert _audit_actions(engine, "identity.department.deleted")


# --- 8. Hub Token management UI & input hardening ----------------------------


def test_hub_tokens_issue_and_revoke_ui(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _login(admin_client, world.sysadmin.employee_no)

    # Unicode superscript digit must be rejected with 422 (never 500)
    bad_num = admin_client.post(
        "/admin/tokens/issue",
        data={"employee_id": "²", "scopes": "hub.read", "ttl_seconds": "3600"},
    )
    assert bad_num.status_code == 422

    issued_resp = admin_client.post(
        "/admin/tokens/issue",
        data={
            "employee_id": str(world.claimant.id),
            "scopes": "hub.read,hub.write",
            "ttl_seconds": "3600",
        },
    )
    assert issued_resp.status_code == 200
    assert issued_resp.headers.get("cache-control") == "no-store, max-age=0"
    assert issued_resp.headers.get("pragma") == "no-cache"
    assert issued_resp.headers.get("referrer-policy") == "no-referrer"
    assert "新令牌已签发" in issued_resp.text

    with Session(engine) as session:
        tok = session.scalar(
            select(HubToken)
            .where(HubToken.employee_id == world.claimant.id)
            .order_by(HubToken.token_id.desc())
        )
        assert tok is not None
        token_id = tok.token_id

    rev = admin_client.post(
        f"/admin/tokens/{token_id}/revoke", data={"reason": "admin_revoked"}
    )
    assert rev.status_code == 303

    with Session(engine) as session:
        tok = session.get(HubToken, token_id)
        assert tok is not None and tok.revoked_at is not None


# --- 9. Cross-company isolation & active-binding conflict --------------------


def test_cross_company_isolation_for_bindings_and_members(
    admin_client: TestClient, engine: Engine, world: World
) -> None:
    _other_co_id, other_admin_id, other_admin_no = _create_second_company(engine)

    # Create a channel binding in the second company
    with Session(engine) as session:
        other_binding = EmployeeChannelBinding(
            employee_id=other_admin_id,
            channel_type="weixin",
            external_user_id="wx-other-company-secret",
            status="active",
            verified_at=datetime.now(UTC),
        )
        session.add(other_binding)
        session.commit()
        other_binding_id = other_binding.id

    # Log in as world.sysadmin (company 1)
    _login(admin_client, world.sysadmin.employee_no)

    # Company 1 bindings page must NOT leak company 2's binding
    page = admin_client.get("/admin/bindings")
    assert page.status_code == 200
    assert "wx-other-company-secret" not in page.text

    # Company 1 cannot unbind company 2's binding (404)
    unbind = admin_client.post(
        "/admin/bindings",
        data={"action": "unbind", "binding_id": str(other_binding_id)},
    )
    assert unbind.status_code == 404

    # Company 1 cannot hijack company 2's (channel_type, external_user_id) (409)
    hijack = admin_client.post(
        "/admin/bindings",
        data={
            "action": "bind",
            "employee_id": str(world.claimant.id),
            "channel_type": "weixin",
            "external_user_id": "wx-other-company-secret",
        },
    )
    assert hijack.status_code == 409

    # Same-company active binding cannot be silently stolen without unbind (409)
    bind1 = admin_client.post(
        "/admin/bindings",
        data={
            "action": "bind",
            "employee_id": str(world.claimant.id),
            "channel_type": "nextcloud",
            "external_user_id": "nc-shared-conflict-01",
        },
    )
    assert bind1.status_code == 303
    steal = admin_client.post(
        "/admin/bindings",
        data={
            "action": "bind",
            "employee_id": str(world.manager.id),
            "channel_type": "nextcloud",
            "external_user_id": "nc-shared-conflict-01",
        },
    )
    assert steal.status_code == 409

    # Cross-company token issue returns identical 404 as nonexistent target (no oracle)
    cross_tok = admin_client.post(
        "/admin/tokens/issue",
        data={
            "employee_id": str(other_admin_id),
            "scopes": "hub.read",
            "ttl_seconds": "3600",
        },
    )
    missing_tok = admin_client.post(
        "/admin/tokens/issue",
        data={
            "employee_id": "999999999",
            "scopes": "hub.read",
            "ttl_seconds": "3600",
        },
    )
    assert cross_tok.status_code == 404
    assert missing_tok.status_code == 404
    assert "目标成员不存在或不属于当前组织。" in cross_tok.text
    assert "目标成员不存在或不属于当前组织。" in missing_tok.text

    # Company 1 cannot disable company 2's employee (404)
    cross_disable = admin_client.post(
        f"/admin/employees/{other_admin_id}/disable", data={"reason": "attack"}
    )
    assert cross_disable.status_code == 404
    assert other_admin_no not in cross_disable.text
