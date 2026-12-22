"""company scope for tasks, policies, decisions, grants and directory links

Revision ID: 0016_company_scope
Revises: 0015_task_lifecycle
Create Date: 2026-12-22

Implements Phase 1A / ``P1A-1`` (Issue #147):

* adds a direct, nullable ``company_id`` (BIGINT FK -> ``companies.id`` with
  ``ON DELETE RESTRICT``) and organisation indexes to ``tasks``,
  ``governance_policy_versions``, ``governance_decisions``,
  ``execution_grants``, ``service_identities`` and ``governance_delegations``;
* scopes the policy-version uniqueness rules by company (``NULLS NOT
  DISTINCT`` keeps historical isolated rows constrained too);
* deterministically backfills each row from verifiable foreign-key /
  principal relationships and **never guesses**: rows with no provable
  company or conflicting participants keep ``company_id IS NULL`` as an
  explicit isolation marker pending manual review.

Downgrade drops the new indexes/constraints/columns and restores the original
global policy-version uniqueness rules.  It does not restore the old data
semantics (dropped ``company_id`` values cannot be recovered); rolling back
requires that no data violates the old global constraints.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "0016_company_scope"
down_revision = "0015_task_lifecycle"
branch_labels = None
depends_on = None

#: Task states excluded from the live-goal duplicate guard (mirrors 0015).
_NON_LIVE_STATES = (
    "'succeeded', 'partial_success', 'denied', 'cancelled', 'timed_out', "
    "'failed'"
)


def _principal_company(
    principal_id: object,
    employees: dict[int, int],
    services: dict[int, int],
) -> tuple[bool, int | None]:
    """Resolve a principal reference to a company.

    Returns ``(resolved, company_id)``.  ``role_*`` and runtime ``rt_*``
    principals carry no directory company (``(True, None)``); malformed or
    dangling ``prin_*`` / ``svc_*`` references are unresolvable.
    """
    if principal_id is None:
        return True, None
    if not isinstance(principal_id, str):
        return False, None
    if principal_id.startswith("role_") or principal_id.startswith("rt_"):
        return True, None
    if principal_id.startswith("prin_"):
        mapping = employees
        raw = principal_id[len("prin_") :]
    elif principal_id.startswith("svc_"):
        mapping = services
        raw = principal_id[len("svc_") :]
    else:
        return False, None
    try:
        pk = int(raw)
    except ValueError:
        return False, None
    company = mapping.get(pk)
    if company is None:
        return False, None
    return True, company


def _service_company(
    value: object, services: dict[int, int]
) -> tuple[bool, int | None]:
    if value is None:
        return True, None
    if isinstance(value, int):
        pk = value
    elif isinstance(value, str):
        raw = value[len("svc_") :] if value.startswith("svc_") else value
        try:
            pk = int(raw)
        except ValueError:
            return False, None
    else:
        return False, None
    company = services.get(pk)
    if company is None:
        return False, None
    return True, company


def _backfill_company_scopes(connection: sa.Connection) -> None:
    employees = {
        int(row[0]): int(row[1])
        for row in connection.execute(
            sa.text("SELECT id, company_id FROM employees")
        )
    }

    # service_identities: owner_employee_id is NOT NULL + FK, so every legacy
    # row has a deterministic company through the accountable owner.
    connection.execute(
        sa.text(
            """
            UPDATE service_identities AS si
               SET company_id = e.company_id
              FROM employees AS e
             WHERE si.owner_employee_id = e.id
               AND si.company_id IS NULL
            """
        )
    )
    services = {
        int(row[0]): int(row[1])
        for row in connection.execute(
            sa.text(
                "SELECT id, company_id FROM service_identities "
                "WHERE company_id IS NOT NULL"
            )
        )
    }

    # governance_delegations: delegator employee is the anchor; any delegatee
    # must be in the same company or the row stays isolated.
    delegation_rows = connection.execute(
        sa.text(
            "SELECT id, delegator_employee_id, delegatee_employee_id, "
            "delegatee_service_identity_id FROM governance_delegations"
        )
    ).all()
    for row_id, delegator_id, delegatee_emp_id, delegatee_svc_id in delegation_rows:
        unresolved = False
        companies: set[int] = set()
        delegator_company = employees.get(int(delegator_id))
        if delegator_company is None:
            unresolved = True
        else:
            companies.add(delegator_company)
        if delegatee_emp_id is not None:
            delegatee_company = employees.get(int(delegatee_emp_id))
            if delegatee_company is None:
                unresolved = True
            else:
                companies.add(delegatee_company)
        if delegatee_svc_id is not None:
            delegatee_company = services.get(int(delegatee_svc_id))
            if delegatee_company is None:
                unresolved = True
            else:
                companies.add(delegatee_company)
        if not unresolved and len(companies) == 1:
            connection.execute(
                sa.text(
                    "UPDATE governance_delegations SET company_id = :company "
                    "WHERE id = :row_id"
                ),
                {"company": next(iter(companies)), "row_id": row_id},
            )

    # governance_policy_versions: deterministic from created_by_employee_id;
    # rows without a creator (or whose creator was SET NULL) stay isolated.
    connection.execute(
        sa.text(
            """
            UPDATE governance_policy_versions AS p
               SET company_id = e.company_id
              FROM employees AS e
             WHERE p.created_by_employee_id = e.id
               AND p.company_id IS NULL
            """
        )
    )

    # tasks: every employee/principal participant must agree on one company.
    task_rows = connection.execute(
        sa.text(
            """
            SELECT id, task_id,
                   requester_principal_id, requester_employee_id,
                   owner_principal_id, owner_employee_id,
                   assignee_principal_id,
                   executor_principal_id, executor_employee_id,
                   approver_principal_id, approver_employee_id
              FROM tasks
            """
        )
    ).mappings().all()
    for row in task_rows:
        unresolved = False
        companies: set[int] = set()
        for column in (
            "requester_employee_id",
            "owner_employee_id",
            "executor_employee_id",
            "approver_employee_id",
        ):
            employee_id = row[column]
            if employee_id is None:
                continue
            company = employees.get(int(employee_id))
            if company is None:
                unresolved = True
            else:
                companies.add(company)
        for column in (
            "requester_principal_id",
            "owner_principal_id",
            "assignee_principal_id",
            "executor_principal_id",
            "approver_principal_id",
        ):
            principal_id = row[column]
            if principal_id is None:
                continue
            ok, company = _principal_company(principal_id, employees, services)
            if not ok:
                unresolved = True
            elif company is not None:
                companies.add(company)
        if not unresolved and len(companies) == 1:
            connection.execute(
                sa.text("UPDATE tasks SET company_id = :company WHERE id = :row_id"),
                {"company": next(iter(companies)), "row_id": row["id"]},
            )

    tasks = {
        str(row[0]): row[1]
        for row in connection.execute(sa.text("SELECT task_id, company_id FROM tasks"))
    }

    # governance_decisions: associated task and/or principal must agree.
    decision_rows = connection.execute(
        sa.text("SELECT id, task_id, principal_id FROM governance_decisions")
    ).all()
    for row_id, task_id, principal_id in decision_rows:
        unresolved = False
        companies: set[int] = set()
        if task_id is not None:
            if task_id not in tasks:
                unresolved = True
            elif tasks[task_id] is None:
                unresolved = True
            else:
                companies.add(int(tasks[task_id]))
        ok, company = _principal_company(principal_id, employees, services)
        if not ok:
            unresolved = True
        elif company is not None:
            companies.add(company)
        if not unresolved and len(companies) == 1:
            connection.execute(
                sa.text(
                    "UPDATE governance_decisions SET company_id = :company "
                    "WHERE id = :row_id"
                ),
                {"company": next(iter(companies)), "row_id": row_id},
            )

    decisions = {
        str(row[0]): row[1]
        for row in connection.execute(
            sa.text("SELECT decision_id, company_id FROM governance_decisions")
        )
    }

    # execution_grants: decision, task and subject must agree.
    grant_rows = connection.execute(
        sa.text(
            """
            SELECT id, decision_id, task_id, subject_id, subject_employee_id,
                   subject_service_identity_id, issued_by_service_identity_id
              FROM execution_grants
            """
        )
    ).all()
    for (
        row_id,
        decision_id,
        task_id,
        subject_id,
        subject_employee_id,
        subject_service_identity_id,
        issued_by_service_identity_id,
    ) in grant_rows:
        unresolved = False
        companies: set[int] = set()
        if decision_id not in decisions:
            unresolved = True
        elif decisions[decision_id] is None:
            unresolved = True
        else:
            companies.add(int(decisions[decision_id]))
        if task_id not in tasks:
            unresolved = True
        elif tasks[task_id] is None:
            unresolved = True
        else:
            companies.add(int(tasks[task_id]))
        ok, company = _principal_company(subject_id, employees, services)
        if not ok:
            unresolved = True
        elif company is not None:
            companies.add(company)
        if subject_employee_id is not None:
            company = employees.get(int(subject_employee_id))
            if company is None:
                unresolved = True
            else:
                companies.add(company)
        ok, company = _service_company(subject_service_identity_id, services)
        if not ok:
            unresolved = True
        elif company is not None:
            companies.add(company)
        ok, company = _service_company(issued_by_service_identity_id, services)
        if not ok:
            unresolved = True
        elif company is not None:
            companies.add(company)
        if not unresolved and len(companies) == 1:
            connection.execute(
                sa.text(
                    "UPDATE execution_grants SET company_id = :company "
                    "WHERE id = :row_id"
                ),
                {"company": next(iter(companies)), "row_id": row_id},
            )


def upgrade() -> None:
    for table_name, fk_name in (
        ("service_identities", "fk_service_identities_company_id_companies"),
        ("governance_delegations", "fk_governance_delegations_company_id_companies"),
        ("governance_policy_versions", "fk_governance_policy_versions_company_id_companies"),
        ("governance_decisions", "fk_governance_decisions_company_id_companies"),
        ("execution_grants", "fk_execution_grants_company_id_companies"),
        ("tasks", "fk_tasks_company_id_companies"),
    ):
        op.add_column(
            table_name, sa.Column("company_id", sa.BigInteger(), nullable=True)
        )
        op.create_foreign_key(
            fk_name,
            table_name,
            "companies",
            ["company_id"],
            ["id"],
            ondelete="RESTRICT",
        )

    _backfill_company_scopes(op.get_bind())

    op.create_index("ix_service_identities_company_id", "service_identities", ["company_id"])
    op.create_index(
        "ix_governance_delegations_company_id",
        "governance_delegations",
        ["company_id"],
    )

    op.create_index(
        "ix_governance_policy_versions_company_id",
        "governance_policy_versions",
        ["company_id"],
    )
    op.create_index(
        "ix_governance_policy_versions_company_policy_status",
        "governance_policy_versions",
        ["company_id", "policy_set_id", "status"],
    )
    op.drop_constraint(
        "uq_governance_policy_versions_policy_set_version",
        "governance_policy_versions",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_governance_policy_versions_company_set_version",
        "governance_policy_versions",
        ["company_id", "policy_set_id", "version"],
        postgresql_nulls_not_distinct=True,
    )
    op.drop_index(
        "uq_governance_policy_versions_published_policy_set",
        table_name="governance_policy_versions",
    )
    op.create_index(
        "uq_governance_policy_versions_company_published_policy_set",
        "governance_policy_versions",
        ["company_id", "policy_set_id"],
        unique=True,
        postgresql_nulls_not_distinct=True,
        postgresql_where=sa.text("status = 'published'"),
    )

    op.create_index(
        "ix_governance_decisions_company_id", "governance_decisions", ["company_id"]
    )
    op.create_index(
        "ix_governance_decisions_company_task_id",
        "governance_decisions",
        ["company_id", "task_id"],
    )
    op.drop_constraint(
        "uq_governance_decisions_task_principal_revision",
        "governance_decisions",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_governance_decisions_task_principal_revision",
        "governance_decisions",
        ["company_id", "task_id", "principal_id", "decision_revision"],
    )

    op.create_index("ix_execution_grants_company_id", "execution_grants", ["company_id"])
    op.create_index(
        "ix_execution_grants_company_status",
        "execution_grants",
        ["company_id", "status"],
    )
    op.create_index(
        "ix_execution_grants_company_task_id",
        "execution_grants",
        ["company_id", "task_id"],
    )

    op.create_index("ix_tasks_company_id", "tasks", ["company_id"])
    op.create_index(
        "ix_tasks_company_state_priority_due",
        "tasks",
        ["company_id", "state", "priority", "due_at"],
    )
    # Scope the live-goal de-duplication index to normal company-owned rows so
    # an isolated legacy task (company_id IS NULL) cannot block a new company
    # submission with the same requester and goal.
    op.drop_index("uq_tasks_live_requester_goal", table_name="tasks")
    op.create_index(
        "uq_tasks_live_requester_goal",
        "tasks",
        ["company_id", "requester_principal_id", "goal_hash"],
        unique=True,
        postgresql_where=sa.text(
            "company_id IS NOT NULL AND goal_hash IS NOT NULL AND "
            f"state NOT IN ({_NON_LIVE_STATES})"
        ),
    )


def downgrade() -> None:
    op.drop_index("uq_tasks_live_requester_goal", table_name="tasks")
    op.create_index(
        "uq_tasks_live_requester_goal",
        "tasks",
        ["requester_principal_id", "goal_hash"],
        unique=True,
        postgresql_where=sa.text(
            f"goal_hash IS NOT NULL AND state NOT IN ({_NON_LIVE_STATES})"
        ),
    )
    op.drop_index(
        "ix_tasks_company_state_priority_due", table_name="tasks"
    )
    op.drop_index("ix_tasks_company_id", table_name="tasks")

    op.drop_index("ix_execution_grants_company_task_id", table_name="execution_grants")
    op.drop_index("ix_execution_grants_company_status", table_name="execution_grants")
    op.drop_index("ix_execution_grants_company_id", table_name="execution_grants")

    op.drop_constraint(
        "uq_governance_decisions_task_principal_revision",
        "governance_decisions",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_governance_decisions_task_principal_revision",
        "governance_decisions",
        ["task_id", "principal_id", "decision_revision"],
    )
    op.drop_index(
        "ix_governance_decisions_company_task_id", table_name="governance_decisions"
    )
    op.drop_index(
        "ix_governance_decisions_company_id", table_name="governance_decisions"
    )

    op.drop_index(
        "uq_governance_policy_versions_company_published_policy_set",
        table_name="governance_policy_versions",
    )
    op.create_index(
        "uq_governance_policy_versions_published_policy_set",
        "governance_policy_versions",
        ["policy_set_id"],
        unique=True,
        postgresql_where=sa.text("status = 'published'"),
    )
    op.drop_constraint(
        "uq_governance_policy_versions_company_set_version",
        "governance_policy_versions",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_governance_policy_versions_policy_set_version",
        "governance_policy_versions",
        ["policy_set_id", "version"],
    )
    op.drop_index(
        "ix_governance_policy_versions_company_policy_status",
        table_name="governance_policy_versions",
    )
    op.drop_index(
        "ix_governance_policy_versions_company_id",
        table_name="governance_policy_versions",
    )

    op.drop_index(
        "ix_governance_delegations_company_id", table_name="governance_delegations"
    )
    op.drop_index("ix_service_identities_company_id", table_name="service_identities")

    for table_name, fk_name in (
        ("tasks", "fk_tasks_company_id_companies"),
        ("execution_grants", "fk_execution_grants_company_id_companies"),
        ("governance_decisions", "fk_governance_decisions_company_id_companies"),
        ("governance_policy_versions", "fk_governance_policy_versions_company_id_companies"),
        ("governance_delegations", "fk_governance_delegations_company_id_companies"),
        ("service_identities", "fk_service_identities_company_id_companies"),
    ):
        op.drop_constraint(fk_name, table_name, type_="foreignkey")
        op.drop_column(table_name, "company_id")
