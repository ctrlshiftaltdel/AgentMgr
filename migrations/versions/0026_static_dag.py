"""Create static DAG plan persistence tables (P4-1 / Issue #198).

Adds four tables anchored to ``requests``:
* ``plans`` -- immutable-content execution plan revisions anchored to
  ``requests.input_revision``, with at most one ``active`` revision per request;
* ``plan_steps`` -- fully immutable expanded authorized call steps;
* ``plan_step_tasks`` -- historical step-to-task bindings (one task belongs to
  at most one step and can never be unbound or transferred; at most one active
  binding per step);
* ``plan_budget_ledger`` -- append-only call budget ledger keyed by globally
  unique ``call_id`` enforcing cumulative cross-revision call/cost budgets.

Frozen migration: deliberately contains zero ``app.*`` imports so it can never
drift with active application code.

``downgrade`` locks ``public.plans``, ``public.plan_steps``,
``public.plan_step_tasks`` and ``public.plan_budget_ledger`` in
``ACCESS EXCLUSIVE MODE`` (parent before child) and refuses rollback if any row
exists in any of the four tables (both online and offline modes).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0026_static_dag"
down_revision: str | None = "0025_outbox_leases"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_PLAN_ID_PATTERN = r"^plan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_CALL_ID_PATTERN = r"^call_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_STEP_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
_ACTION_PATTERN = r"^[a-z][a-z0-9_.-]{0,127}$"
_SERVICE_KEY_PATTERN = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
_SEMVER_PATTERN = r"^[0-9]+\.[0-9]+\.[0-9]+$"
_REQUESTER_PRINCIPAL_PATTERN = r"^(prin|svc)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_OWNER_PRINCIPAL_PATTERN = r"^(prin|role)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SHA256_HEX = r"^[a-f0-9]{64}$"
_SHA256_PREFIXED = r"^sha256:[a-f0-9]{64}$"

_PLAN_STATUSES_SQL = (
    "'awaiting_input', 'awaiting_authorization', 'awaiting_approval', "
    "'awaiting_confirmation', 'running', 'reconciling', 'needs_human', "
    "'succeeded', 'partially_succeeded', 'failed', 'cancelled'"
)
_PLAN_TERMINAL_STATUSES_SQL = (
    "'succeeded', 'partially_succeeded', 'failed', 'cancelled'"
)

_PLANS_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.plans_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    req_row record;
    emp_company_id bigint;
    expected_principal_id text;
    existing_plan_id text;
    existing_request_id bigint;
BEGIN
    SELECT
        r.company_id,
        r.requester_principal_id,
        r.requester_employee_id,
        r.input_revision
    INTO req_row
    FROM public.requests AS r
    WHERE r.id = NEW.request_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'plan references missing request id: %', NEW.request_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF req_row.company_id IS DISTINCT FROM NEW.company_id THEN
        RAISE EXCEPTION
            'plan company_id does not match request company_id'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF req_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id THEN
        RAISE EXCEPTION
            'plan requester_principal_id does not match request'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF req_row.requester_employee_id IS DISTINCT FROM NEW.requester_employee_id THEN
        RAISE EXCEPTION
            'plan requester_employee_id does not match request'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.input_revision > req_row.input_revision THEN
        RAISE EXCEPTION
            'plan input_revision % exceeds request input_revision %',
            NEW.input_revision, req_row.input_revision
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.requester_employee_id IS NOT NULL THEN
        SELECT e.company_id INTO emp_company_id
        FROM public.employees AS e
        WHERE e.id = NEW.requester_employee_id;

        IF NOT FOUND OR emp_company_id IS DISTINCT FROM NEW.company_id THEN
            RAISE EXCEPTION
                'plan requester_employee_id belongs to a different company'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NEW.requester_principal_id LIKE 'prin_%' THEN
            expected_principal_id := 'prin_' || CASE
                WHEN length(NEW.requester_employee_id::text) < 4
                    THEN lpad(NEW.requester_employee_id::text, 4, '0')
                ELSE NEW.requester_employee_id::text
            END;
            IF NEW.requester_principal_id IS DISTINCT FROM expected_principal_id THEN
                RAISE EXCEPTION
                    'plan requester_principal_id does not match requester_employee_id'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;

    IF NEW.owner_employee_id IS NOT NULL THEN
        SELECT e.company_id INTO emp_company_id
        FROM public.employees AS e
        WHERE e.id = NEW.owner_employee_id;

        IF NOT FOUND OR emp_company_id IS DISTINCT FROM NEW.company_id THEN
            RAISE EXCEPTION
                'plan owner_employee_id belongs to a different company'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NEW.owner_principal_id LIKE 'prin_%' THEN
            expected_principal_id := 'prin_' || CASE
                WHEN length(NEW.owner_employee_id::text) < 4
                    THEN lpad(NEW.owner_employee_id::text, 4, '0')
                ELSE NEW.owner_employee_id::text
            END;
            IF NEW.owner_principal_id IS DISTINCT FROM expected_principal_id THEN
                RAISE EXCEPTION
                    'plan owner_principal_id does not match owner_employee_id'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;

    SELECT p.plan_id INTO existing_plan_id
    FROM public.plans AS p
    WHERE p.request_id = NEW.request_id
    LIMIT 1;
    IF FOUND AND existing_plan_id IS DISTINCT FROM NEW.plan_id THEN
        RAISE EXCEPTION
            'request % already bound to plan_id %',
            NEW.request_id, existing_plan_id
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT p.request_id INTO existing_request_id
    FROM public.plans AS p
    WHERE p.plan_id = NEW.plan_id
    LIMIT 1;
    IF FOUND AND existing_request_id IS DISTINCT FROM NEW.request_id THEN
        RAISE EXCEPTION
            'plan_id % already bound to request %',
            NEW.plan_id, existing_request_id
            USING ERRCODE = 'restrict_violation';
    END IF;

    RETURN NEW;
END;
$$;
"""

_PLANS_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.plans_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'plans rows cannot be deleted'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF OLD.revision_state IN ('superseded', 'closed') THEN
        RAISE EXCEPTION
            'plans row in state % is immutable', OLD.revision_state
            USING ERRCODE = 'restrict_violation';
    END IF;

    FOR col_name IN
        SELECT a.attname
        FROM pg_attribute a
        WHERE a.attrelid = TG_RELID
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND a.attname <> ALL (
              ARRAY[
                  'revision_state',
                  'status',
                  'status_summary',
                  'superseded_by_revision',
                  'activated_at',
                  'superseded_at',
                  'closed_at',
                  'updated_at'
              ]::text[]
          )
        ORDER BY a.attnum
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF changed THEN
            RAISE EXCEPTION
                'plans column is immutable: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    IF OLD.revision_state = 'active' AND NEW.revision_state = 'pending' THEN
        RAISE EXCEPTION
            'active plan revision cannot revert to pending'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at THEN
        RAISE EXCEPTION
            'plans activated_at is immutable once set'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.revision_state = 'superseded' AND NEW.superseded_by_revision IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM public.plans AS p
            WHERE p.request_id = NEW.request_id
              AND p.revision = NEW.superseded_by_revision
        ) THEN
            RAISE EXCEPTION
                'superseded_by_revision % does not exist for request %',
                NEW.superseded_by_revision, NEW.request_id
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
"""

_PLAN_STEPS_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.plan_steps_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    plan_step_count integer;
    svc_key text;
    cap_row record;
    op_row record;
    dep_elem jsonb;
    dep_text text;
BEGIN
    SELECT p.step_count INTO plan_step_count
    FROM public.plans AS p
    WHERE p.id = NEW.plan_row_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'plan_step references missing plan row %', NEW.plan_row_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF NEW.step_order >= plan_step_count THEN
        RAISE EXCEPTION
            'plan_step step_order % must be less than plan step_count %',
            NEW.step_order, plan_step_count
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT s.service_key INTO svc_key
    FROM public.dispatch_services AS s
    WHERE s.id = NEW.service_id;

    IF NOT FOUND OR svc_key IS DISTINCT FROM NEW.service_key THEN
        RAISE EXCEPTION
            'plan_step service_key does not match dispatch_services row'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.dispatch_service_companies AS sc
        WHERE sc.service_id = NEW.service_id
          AND sc.company_id = NEW.company_id
    ) THEN
        RAISE EXCEPTION
            'dispatch service % is not applicable to company %',
            NEW.service_id, NEW.company_id
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        c.service_id,
        c.tool_contract_id,
        c.tool_contract_version,
        c.tool_contract_hash
    INTO cap_row
    FROM public.dispatch_capabilities AS c
    WHERE c.id = NEW.capability_id;

    IF NOT FOUND
       OR cap_row.service_id IS DISTINCT FROM NEW.service_id
       OR cap_row.tool_contract_id IS DISTINCT FROM NEW.tool_contract_id
       OR cap_row.tool_contract_version IS DISTINCT FROM NEW.tool_contract_version
       OR cap_row.tool_contract_hash IS NULL
       OR cap_row.tool_contract_hash IS DISTINCT FROM NEW.tool_contract_hash THEN
        RAISE EXCEPTION
            'plan_step capability contract does not match dispatch_capabilities row'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.operation_id IS NOT NULL THEN
        SELECT
            o.company_id,
            o.service_id,
            o.operation_key,
            o.operation_fingerprint
        INTO op_row
        FROM public.business_operations AS o
        WHERE o.id = NEW.operation_id;

        IF NOT FOUND
           OR op_row.company_id IS DISTINCT FROM NEW.company_id
           OR op_row.service_id IS DISTINCT FROM NEW.service_id
           OR op_row.operation_key IS DISTINCT FROM NEW.operation_key
           OR op_row.operation_fingerprint IS DISTINCT FROM NEW.operation_fingerprint THEN
            RAISE EXCEPTION
                'plan_step business operation binding mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    FOR dep_elem IN SELECT value FROM jsonb_array_elements(NEW.depends_on) LOOP
        IF jsonb_typeof(dep_elem) IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION
                'plan_step depends_on entries must be strings'
                USING ERRCODE = 'restrict_violation';
        END IF;
        dep_text := dep_elem #>> '{}';
        IF dep_text !~ '^[a-z][a-z0-9_-]{0,63}$' THEN
            RAISE EXCEPTION
                'plan_step depends_on entry has invalid format: %', dep_text
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF dep_text = NEW.step_id THEN
            RAISE EXCEPTION
                'plan_step cannot depend on itself: %', NEW.step_id
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    RETURN NEW;
END;
$$;
"""

_PLAN_STEPS_IMMUTABLE_FN = r"""
CREATE OR REPLACE FUNCTION public.plan_steps_immutable_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'plan_steps rows are immutable (% denied)', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

_PLAN_STEP_TASKS_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.plan_step_tasks_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    task_company_id bigint;
    step_row record;
    bot_row record;
    prev_status text;
BEGIN
    SELECT t.company_id INTO task_company_id
    FROM public.tasks AS t
    WHERE t.task_id = NEW.task_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'plan_step_task references missing task: %', NEW.task_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF task_company_id IS NULL OR task_company_id IS DISTINCT FROM NEW.company_id THEN
        RAISE EXCEPTION
            'plan_step_task task company_id mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT s.plan_row_id, s.call_role, s.operation_id
    INTO step_row
    FROM public.plan_steps AS s
    WHERE s.id = NEW.step_row_id;

    IF NOT FOUND
       OR step_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
       OR step_row.call_role IS DISTINCT FROM NEW.call_role THEN
        RAISE EXCEPTION
            'plan_step_task does not match plan_step plan_row_id or call_role'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF step_row.operation_id IS NOT NULL THEN
        SELECT b.company_id, b.operation_id, b.request_id, b.call_role
        INTO bot_row
        FROM public.business_operation_tasks AS b
        WHERE b.task_id = NEW.task_id;

        IF FOUND THEN
            IF bot_row.company_id IS DISTINCT FROM NEW.company_id
               OR bot_row.operation_id IS DISTINCT FROM step_row.operation_id
               OR bot_row.call_role IS DISTINCT FROM NEW.call_role
               OR (bot_row.request_id IS NOT NULL AND bot_row.request_id IS DISTINCT FROM NEW.request_id) THEN
                RAISE EXCEPTION
                    'plan_step_task conflicts with business_operation_tasks binding'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;

    IF NEW.replaces_binding_id IS NOT NULL THEN
        SELECT b.binding_status INTO prev_status
        FROM public.plan_step_tasks AS b
        WHERE b.id = NEW.replaces_binding_id
          AND b.step_row_id = NEW.step_row_id;

        IF NOT FOUND OR prev_status = 'active' THEN
            RAISE EXCEPTION
                'replaced plan_step_task binding must exist on same step and be inactive'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
"""

_PLAN_STEP_TASKS_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.plan_step_tasks_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'plan_step_tasks bindings cannot be deleted'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF OLD.binding_status <> 'active' THEN
        RAISE EXCEPTION
            'inactive plan_step_tasks binding is immutable'
            USING ERRCODE = 'restrict_violation';
    END IF;

    FOR col_name IN
        SELECT a.attname
        FROM pg_attribute a
        WHERE a.attrelid = TG_RELID
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND a.attname <> ALL (
              ARRAY[
                  'binding_status',
                  'deactivation_reason',
                  'deactivated_at',
                  'updated_at'
              ]::text[]
          )
        ORDER BY a.attnum
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF changed THEN
            RAISE EXCEPTION
                'plan_step_tasks column is immutable (task cannot be unbound or transferred): %',
                col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    IF NEW.binding_status NOT IN ('active', 'superseded', 'closed') THEN
        RAISE EXCEPTION
            'invalid plan_step_tasks binding_status: %', NEW.binding_status
            USING ERRCODE = 'restrict_violation';
    END IF;

    RETURN NEW;
END;
$$;
"""

_PLAN_BUDGET_LEDGER_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.plan_budget_ledger_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    plan_row record;
    task_company_id bigint;
    used_calls integer;
    used_cost numeric(18, 6);
BEGIN
    PERFORM pg_advisory_xact_lock(
        hashtextextended('plan_budget:' || NEW.request_id::text, 0)
    );

    SELECT t.company_id INTO task_company_id
    FROM public.tasks AS t
    WHERE t.task_id = NEW.task_id;

    IF NOT FOUND OR task_company_id IS DISTINCT FROM NEW.company_id THEN
        RAISE EXCEPTION
            'plan_budget_ledger task company_id mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        p.revision_state,
        p.budget_max_calls,
        p.budget_max_cost_units
    INTO plan_row
    FROM public.plans AS p
    WHERE p.id = NEW.plan_row_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'plan_budget_ledger references missing plan row %', NEW.plan_row_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF plan_row.revision_state IS DISTINCT FROM 'active' THEN
        RAISE EXCEPTION
            'plan_budget_ledger requires active plan revision (got %)',
            plan_row.revision_state
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.plan_step_tasks AS b
        WHERE b.step_row_id = NEW.step_row_id
          AND b.task_id = NEW.task_id
          AND b.company_id = NEW.company_id
          AND b.request_id = NEW.request_id
          AND b.plan_row_id = NEW.plan_row_id
          AND b.plan_id = NEW.plan_id
          AND b.revision = NEW.revision
          AND b.step_id = NEW.step_id
          AND b.call_role = NEW.call_role
          AND b.binding_status = 'active'
    ) THEN
        RAISE EXCEPTION
            'plan_budget_ledger requires an active matching plan_step_tasks binding'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        count(*)::integer,
        coalesce(sum(l.cost_units), 0)::numeric(18, 6)
    INTO used_calls, used_cost
    FROM public.plan_budget_ledger AS l
    WHERE l.request_id = NEW.request_id;

    IF (used_calls + 1) > plan_row.budget_max_calls THEN
        RAISE EXCEPTION
            'plan cumulative call budget exceeded (% + 1 > %)',
            used_calls, plan_row.budget_max_calls
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF plan_row.budget_max_cost_units IS NOT NULL
       AND (used_cost + NEW.cost_units) > plan_row.budget_max_cost_units THEN
        RAISE EXCEPTION
            'plan cumulative cost budget exceeded (% + % > %)',
            used_cost, NEW.cost_units, plan_row.budget_max_cost_units
            USING ERRCODE = 'restrict_violation';
    END IF;

    RETURN NEW;
END;
$$;
"""

_PLAN_BUDGET_LEDGER_IMMUTABLE_FN = r"""
CREATE OR REPLACE FUNCTION public.plan_budget_ledger_immutable_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'plan_budget_ledger rows are immutable (% denied)', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""


def upgrade() -> None:
    op.create_table(
        "plans",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("plan_id", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("input_revision", sa.Integer(), nullable=False),
        sa.Column("plan_hash", sa.Text(), nullable=False),
        sa.Column(
            "canonical_plan",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("requester_principal_id", sa.Text(), nullable=False),
        sa.Column("requester_employee_id", sa.BigInteger(), nullable=True),
        sa.Column("owner_principal_id", sa.Text(), nullable=False),
        sa.Column("owner_employee_id", sa.BigInteger(), nullable=True),
        sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("budget_max_steps", sa.Integer(), nullable=False),
        sa.Column("budget_max_calls", sa.Integer(), nullable=False),
        sa.Column(
            "budget_max_cost_units",
            sa.Numeric(precision=18, scale=6),
            nullable=True,
        ),
        sa.Column("budget_max_runtime_seconds", sa.Integer(), nullable=False),
        sa.Column("step_count", sa.Integer(), nullable=False),
        sa.Column(
            "revision_state",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column(
            "status",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'awaiting_authorization'"),
        ),
        sa.Column(
            "status_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column("superseded_by_revision", sa.Integer(), nullable=True),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("superseded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_plans"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_plans_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_plans_request_company",
        ),
        sa.ForeignKeyConstraint(
            ["requester_employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_plans_requester_employee_id_employees",
        ),
        sa.ForeignKeyConstraint(
            ["owner_employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_plans_owner_employee_id_employees",
        ),
        sa.UniqueConstraint("plan_id", "revision", name="uq_plans_plan_id_revision"),
        sa.UniqueConstraint("request_id", "revision", name="uq_plans_request_revision"),
        sa.UniqueConstraint(
            "id",
            "company_id",
            "request_id",
            "plan_id",
            "revision",
            name="uq_plans_identity",
        ),
        sa.CheckConstraint(
            f"plan_id ~ '{_PLAN_ID_PATTERN}'",
            name=op.f("ck_plans_plan_id_format"),
        ),
        sa.CheckConstraint(
            "revision >= 1",
            name=op.f("ck_plans_revision_positive"),
        ),
        sa.CheckConstraint(
            "input_revision >= 1",
            name=op.f("ck_plans_input_revision_positive"),
        ),
        sa.CheckConstraint(
            f"plan_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_plans_plan_hash_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(canonical_plan) = 'object' AND canonical_plan <> '{}'::jsonb",
            name=op.f("ck_plans_canonical_plan_object"),
        ),
        sa.CheckConstraint(
            f"requester_principal_id ~ '{_REQUESTER_PRINCIPAL_PATTERN}'",
            name=op.f("ck_plans_requester_principal_format"),
        ),
        sa.CheckConstraint(
            f"owner_principal_id ~ '{_OWNER_PRINCIPAL_PATTERN}'",
            name=op.f("ck_plans_owner_principal_format"),
        ),
        sa.CheckConstraint(
            "owner_principal_id NOT LIKE 'prin_%' OR owner_employee_id IS NOT NULL",
            name=op.f("ck_plans_owner_person_requires_employee"),
        ),
        sa.CheckConstraint(
            "budget_max_steps >= 1 AND budget_max_steps <= 10",
            name=op.f("ck_plans_budget_max_steps_bounds"),
        ),
        sa.CheckConstraint(
            "budget_max_calls >= 1 AND budget_max_calls <= 1000",
            name=op.f("ck_plans_budget_max_calls_bounds"),
        ),
        sa.CheckConstraint(
            "budget_max_cost_units IS NULL OR budget_max_cost_units >= 0",
            name=op.f("ck_plans_budget_max_cost_non_negative"),
        ),
        sa.CheckConstraint(
            "budget_max_runtime_seconds >= 1 AND budget_max_runtime_seconds <= 86400",
            name=op.f("ck_plans_budget_max_runtime_bounds"),
        ),
        sa.CheckConstraint(
            "step_count >= 1 AND step_count <= 10 AND step_count <= budget_max_steps",
            name=op.f("ck_plans_step_count_bounds"),
        ),
        sa.CheckConstraint(
            "revision_state IN ('pending', 'active', 'superseded', 'closed')",
            name=op.f("ck_plans_revision_state_allowed"),
        ),
        sa.CheckConstraint(
            f"status IN ({_PLAN_STATUSES_SQL})",
            name=op.f("ck_plans_status_allowed"),
        ),
        sa.CheckConstraint(
            "status_summary IS NULL OR jsonb_typeof(status_summary) = 'object'",
            name=op.f("ck_plans_status_summary_object"),
        ),
        sa.CheckConstraint(
            "superseded_by_revision IS NULL OR superseded_by_revision > revision",
            name=op.f("ck_plans_superseded_revision_forward"),
        ),
        sa.CheckConstraint(
            "(revision_state = 'pending' AND activated_at IS NULL "
            "AND superseded_at IS NULL AND superseded_by_revision IS NULL "
            "AND closed_at IS NULL) OR "
            "(revision_state = 'active' AND activated_at IS NOT NULL "
            "AND superseded_at IS NULL AND superseded_by_revision IS NULL "
            "AND closed_at IS NULL) OR "
            "(revision_state = 'superseded' AND superseded_at IS NOT NULL "
            "AND closed_at IS NULL) OR "
            "(revision_state = 'closed' AND closed_at IS NOT NULL "
            "AND superseded_at IS NULL AND superseded_by_revision IS NULL "
            f"AND status IN ({_PLAN_TERMINAL_STATUSES_SQL}))",
            name=op.f("ck_plans_revision_state_timestamps"),
        ),
    )
    op.create_index(
        "uq_plans_active_request",
        "plans",
        ["request_id"],
        unique=True,
        postgresql_where=sa.text("revision_state = 'active'"),
    )
    op.create_index("ix_plans_company_id", "plans", ["company_id"])
    op.create_index("ix_plans_company_status", "plans", ["company_id", "status"])
    op.create_index(
        "ix_plans_request_revision_state",
        "plans",
        ["request_id", "revision_state"],
    )
    op.create_index("ix_plans_owner_employee_id", "plans", ["owner_employee_id"])
    op.create_index(
        "ix_plans_requester_employee_id", "plans", ["requester_employee_id"]
    )

    op.create_table(
        "plan_steps",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("plan_row_id", sa.BigInteger(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_id", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("step_id", sa.Text(), nullable=False),
        sa.Column("step_order", sa.Integer(), nullable=False),
        sa.Column("action_id", sa.Text(), nullable=False),
        sa.Column("call_role", sa.Text(), nullable=False),
        sa.Column("service_id", sa.BigInteger(), nullable=False),
        sa.Column("capability_id", sa.BigInteger(), nullable=False),
        sa.Column("service_key", sa.Text(), nullable=False),
        sa.Column("tool_contract_id", sa.Text(), nullable=False),
        sa.Column("tool_contract_version", sa.Text(), nullable=False),
        sa.Column("tool_contract_hash", sa.Text(), nullable=False),
        sa.Column("operation_id", sa.BigInteger(), nullable=True),
        sa.Column("operation_key", sa.Text(), nullable=True),
        sa.Column("operation_fingerprint", sa.Text(), nullable=True),
        sa.Column(
            "depends_on",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "resource_scope",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "argument_template",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "allowed_input_fields",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "allowed_output_fields",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "completion_condition",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "estimated_calls",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "estimated_cost_units",
            sa.Numeric(precision=18, scale=6),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_plan_steps"),
        sa.ForeignKeyConstraint(
            ["plan_row_id", "company_id", "request_id", "plan_id", "revision"],
            [
                "plans.id",
                "plans.company_id",
                "plans.request_id",
                "plans.plan_id",
                "plans.revision",
            ],
            ondelete="RESTRICT",
            name="fk_plan_steps_plan_identity",
        ),
        sa.ForeignKeyConstraint(
            ["service_id"],
            ["dispatch_services.id"],
            ondelete="RESTRICT",
            name="fk_plan_steps_service_id_dispatch_services",
        ),
        sa.ForeignKeyConstraint(
            ["capability_id"],
            ["dispatch_capabilities.id"],
            ondelete="RESTRICT",
            name="fk_plan_steps_capability_id_dispatch_capabilities",
        ),
        sa.ForeignKeyConstraint(
            ["operation_id", "company_id"],
            ["business_operations.id", "business_operations.company_id"],
            ondelete="RESTRICT",
            name="fk_plan_steps_operation_company",
        ),
        sa.UniqueConstraint(
            "plan_id",
            "revision",
            "step_id",
            name="uq_plan_steps_plan_rev_step",
        ),
        sa.UniqueConstraint(
            "plan_row_id",
            "step_order",
            name="uq_plan_steps_plan_row_order",
        ),
        sa.UniqueConstraint(
            "id",
            "company_id",
            "request_id",
            "plan_id",
            "revision",
            "step_id",
            name="uq_plan_steps_identity",
        ),
        sa.CheckConstraint(
            f"step_id ~ '{_STEP_ID_PATTERN}'",
            name=op.f("ck_plan_steps_step_id_format"),
        ),
        sa.CheckConstraint(
            "step_order >= 0 AND step_order < 10",
            name=op.f("ck_plan_steps_step_order_bounds"),
        ),
        sa.CheckConstraint(
            f"action_id ~ '{_ACTION_PATTERN}'",
            name=op.f("ck_plan_steps_action_id_format"),
        ),
        sa.CheckConstraint(
            "call_role IN ('preview', 'primary_write', 'verify_readback', 'compensation')",
            name=op.f("ck_plan_steps_call_role_allowed"),
        ),
        sa.CheckConstraint(
            f"service_key ~ '{_SERVICE_KEY_PATTERN}'",
            name=op.f("ck_plan_steps_service_key_format"),
        ),
        sa.CheckConstraint(
            f"tool_contract_id ~ '{_SERVICE_KEY_PATTERN}'",
            name=op.f("ck_plan_steps_tool_contract_id_format"),
        ),
        sa.CheckConstraint(
            f"tool_contract_version ~ '{_SEMVER_PATTERN}'",
            name=op.f("ck_plan_steps_tool_contract_version_format"),
        ),
        sa.CheckConstraint(
            f"tool_contract_hash ~ '{_SHA256_HEX}'",
            name=op.f("ck_plan_steps_tool_contract_hash_format"),
        ),
        sa.CheckConstraint(
            "operation_key IS NULL OR "
            "(length(trim(operation_key)) > 0 AND length(operation_key) <= 255)",
            name=op.f("ck_plan_steps_operation_key_bounds"),
        ),
        sa.CheckConstraint(
            f"operation_fingerprint IS NULL OR operation_fingerprint ~ '{_SHA256_HEX}'",
            name=op.f("ck_plan_steps_operation_fingerprint_format"),
        ),
        sa.CheckConstraint(
            "(operation_key IS NULL) = (operation_fingerprint IS NULL)",
            name=op.f("ck_plan_steps_operation_pair"),
        ),
        sa.CheckConstraint(
            "operation_id IS NULL OR "
            "(operation_key IS NOT NULL AND operation_fingerprint IS NOT NULL)",
            name=op.f("ck_plan_steps_operation_id_requires_key"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(depends_on) = 'array'",
            name=op.f("ck_plan_steps_depends_on_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(resource_scope) = 'object' AND resource_scope <> '{}'::jsonb",
            name=op.f("ck_plan_steps_resource_scope_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(argument_template) = 'object'",
            name=op.f("ck_plan_steps_argument_template_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(allowed_input_fields) = 'array'",
            name=op.f("ck_plan_steps_allowed_input_fields_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(allowed_output_fields) = 'array'",
            name=op.f("ck_plan_steps_allowed_output_fields_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(completion_condition) = 'object' "
            "AND completion_condition <> '{}'::jsonb",
            name=op.f("ck_plan_steps_completion_condition_object"),
        ),
        sa.CheckConstraint(
            "estimated_calls >= 1 AND estimated_calls <= 100",
            name=op.f("ck_plan_steps_estimated_calls_bounds"),
        ),
        sa.CheckConstraint(
            "estimated_cost_units >= 0",
            name=op.f("ck_plan_steps_estimated_cost_non_negative"),
        ),
        sa.CheckConstraint(
            "timeout_seconds >= 1 AND timeout_seconds <= 86400",
            name=op.f("ck_plan_steps_timeout_seconds_bounds"),
        ),
    )
    op.create_index("ix_plan_steps_plan_row_id", "plan_steps", ["plan_row_id"])
    op.create_index(
        "ix_plan_steps_company_request",
        "plan_steps",
        ["company_id", "request_id"],
    )
    op.create_index("ix_plan_steps_service_id", "plan_steps", ["service_id"])
    op.create_index("ix_plan_steps_capability_id", "plan_steps", ["capability_id"])
    op.create_index("ix_plan_steps_operation_id", "plan_steps", ["operation_id"])

    op.create_table(
        "plan_step_tasks",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_row_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_id", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("step_row_id", sa.BigInteger(), nullable=False),
        sa.Column("step_id", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Text(), nullable=False),
        sa.Column("call_role", sa.Text(), nullable=False),
        sa.Column(
            "binding_status",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column("replaces_binding_id", sa.BigInteger(), nullable=True),
        sa.Column("deactivation_reason", sa.Text(), nullable=True),
        sa.Column(
            "bound_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("deactivated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_plan_step_tasks"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_plan_step_tasks_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["step_row_id", "company_id", "request_id", "plan_id", "revision", "step_id"],
            [
                "plan_steps.id",
                "plan_steps.company_id",
                "plan_steps.request_id",
                "plan_steps.plan_id",
                "plan_steps.revision",
                "plan_steps.step_id",
            ],
            ondelete="RESTRICT",
            name="fk_plan_step_tasks_step_identity",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_plan_step_tasks_task_id_tasks",
        ),
        sa.ForeignKeyConstraint(
            ["replaces_binding_id", "step_row_id"],
            ["plan_step_tasks.id", "plan_step_tasks.step_row_id"],
            ondelete="RESTRICT",
            name="fk_plan_step_tasks_replaces_same_step",
        ),
        sa.UniqueConstraint("task_id", name="uq_plan_step_tasks_task_id"),
        sa.UniqueConstraint("id", "step_row_id", name="uq_plan_step_tasks_id_step_row"),
        sa.CheckConstraint(
            "call_role IN ('preview', 'primary_write', 'verify_readback', 'compensation')",
            name=op.f("ck_plan_step_tasks_call_role_allowed"),
        ),
        sa.CheckConstraint(
            "binding_status IN ('active', 'superseded', 'closed')",
            name=op.f("ck_plan_step_tasks_binding_status_allowed"),
        ),
        sa.CheckConstraint(
            "replaces_binding_id IS NULL OR replaces_binding_id <> id",
            name=op.f("ck_plan_step_tasks_replaces_not_self"),
        ),
        sa.CheckConstraint(
            "(binding_status = 'active' AND deactivation_reason IS NULL "
            "AND deactivated_at IS NULL) OR "
            "(binding_status IN ('superseded', 'closed') "
            "AND deactivation_reason IS NOT NULL "
            "AND length(trim(deactivation_reason)) > 0 "
            "AND deactivated_at IS NOT NULL)",
            name=op.f("ck_plan_step_tasks_deactivation_pairing"),
        ),
    )
    op.create_index(
        "uq_plan_step_tasks_one_active_per_step",
        "plan_step_tasks",
        ["step_row_id"],
        unique=True,
        postgresql_where=sa.text("binding_status = 'active'"),
    )
    op.create_index(
        "uq_plan_step_tasks_replaces_binding",
        "plan_step_tasks",
        ["replaces_binding_id"],
        unique=True,
        postgresql_where=sa.text("replaces_binding_id IS NOT NULL"),
    )
    op.create_index(
        "ix_plan_step_tasks_company_request",
        "plan_step_tasks",
        ["company_id", "request_id"],
    )
    op.create_index(
        "ix_plan_step_tasks_plan_step",
        "plan_step_tasks",
        ["plan_id", "revision", "step_id"],
    )
    op.create_index(
        "ix_plan_step_tasks_step_row_id",
        "plan_step_tasks",
        ["step_row_id"],
    )

    op.create_table(
        "plan_budget_ledger",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("call_id", sa.Text(), nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_row_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_id", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("step_row_id", sa.BigInteger(), nullable=False),
        sa.Column("step_id", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Text(), nullable=False),
        sa.Column("call_role", sa.Text(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("cost_units", sa.Numeric(precision=18, scale=6), nullable=False),
        sa.Column(
            "recorded_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_plan_budget_ledger"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_plan_budget_ledger_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_plan_budget_ledger_request_company",
        ),
        sa.ForeignKeyConstraint(
            ["plan_row_id", "company_id", "request_id", "plan_id", "revision"],
            [
                "plans.id",
                "plans.company_id",
                "plans.request_id",
                "plans.plan_id",
                "plans.revision",
            ],
            ondelete="RESTRICT",
            name="fk_plan_budget_ledger_plan_identity",
        ),
        sa.ForeignKeyConstraint(
            ["step_row_id", "company_id", "request_id", "plan_id", "revision", "step_id"],
            [
                "plan_steps.id",
                "plan_steps.company_id",
                "plan_steps.request_id",
                "plan_steps.plan_id",
                "plan_steps.revision",
                "plan_steps.step_id",
            ],
            ondelete="RESTRICT",
            name="fk_plan_budget_ledger_step_identity",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_plan_budget_ledger_task_id_tasks",
        ),
        sa.UniqueConstraint("call_id", name="uq_plan_budget_ledger_call_id"),
        sa.CheckConstraint(
            f"call_id ~ '{_CALL_ID_PATTERN}'",
            name=op.f("ck_plan_budget_ledger_call_id_format"),
        ),
        sa.CheckConstraint(
            "call_role IN ('preview', 'primary_write', 'verify_readback', 'compensation')",
            name=op.f("ck_plan_budget_ledger_call_role_allowed"),
        ),
        sa.CheckConstraint(
            "attempt >= 1",
            name=op.f("ck_plan_budget_ledger_attempt_positive"),
        ),
        sa.CheckConstraint(
            "cost_units >= 0",
            name=op.f("ck_plan_budget_ledger_cost_units_non_negative"),
        ),
    )
    op.create_index("ix_plan_budget_ledger_request", "plan_budget_ledger", ["request_id"])
    op.create_index(
        "ix_plan_budget_ledger_plan_rev",
        "plan_budget_ledger",
        ["plan_id", "revision"],
    )
    op.create_index("ix_plan_budget_ledger_task", "plan_budget_ledger", ["task_id"])
    op.create_index(
        "ix_plan_budget_ledger_company_request",
        "plan_budget_ledger",
        ["company_id", "request_id"],
    )
    op.create_index(
        "ix_plan_budget_ledger_step_row_id",
        "plan_budget_ledger",
        ["step_row_id"],
    )

    op.execute(_PLANS_INSERT_GUARD_FN)
    op.execute(_PLANS_GUARD_FN)
    op.execute(_PLAN_STEPS_INSERT_GUARD_FN)
    op.execute(_PLAN_STEPS_IMMUTABLE_FN)
    op.execute(_PLAN_STEP_TASKS_INSERT_GUARD_FN)
    op.execute(_PLAN_STEP_TASKS_GUARD_FN)
    op.execute(_PLAN_BUDGET_LEDGER_INSERT_GUARD_FN)
    op.execute(_PLAN_BUDGET_LEDGER_IMMUTABLE_FN)

    op.execute(
        "CREATE TRIGGER trg_plans_insert_guard "
        "BEFORE INSERT ON public.plans "
        "FOR EACH ROW EXECUTE FUNCTION public.plans_insert_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_plans_guard "
        "BEFORE UPDATE OR DELETE ON public.plans "
        "FOR EACH ROW EXECUTE FUNCTION public.plans_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_plan_steps_insert_guard "
        "BEFORE INSERT ON public.plan_steps "
        "FOR EACH ROW EXECUTE FUNCTION public.plan_steps_insert_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_plan_steps_immutable_guard "
        "BEFORE UPDATE OR DELETE ON public.plan_steps "
        "FOR EACH ROW EXECUTE FUNCTION public.plan_steps_immutable_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_plan_step_tasks_insert_guard "
        "BEFORE INSERT ON public.plan_step_tasks "
        "FOR EACH ROW EXECUTE FUNCTION public.plan_step_tasks_insert_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_plan_step_tasks_guard "
        "BEFORE UPDATE OR DELETE ON public.plan_step_tasks "
        "FOR EACH ROW EXECUTE FUNCTION public.plan_step_tasks_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_plan_budget_ledger_insert_guard "
        "BEFORE INSERT ON public.plan_budget_ledger "
        "FOR EACH ROW EXECUTE FUNCTION public.plan_budget_ledger_insert_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_plan_budget_ledger_immutable_guard "
        "BEFORE UPDATE OR DELETE ON public.plan_budget_ledger "
        "FOR EACH ROW EXECUTE FUNCTION public.plan_budget_ledger_immutable_guard()"
    )


def downgrade() -> None:
    op.execute(
        "LOCK TABLE public.plans, public.plan_steps, "
        "public.plan_step_tasks, public.plan_budget_ledger "
        "IN ACCESS EXCLUSIVE MODE"
    )

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM public.plan_budget_ledger)
                   OR EXISTS (SELECT 1 FROM public.plan_step_tasks)
                   OR EXISTS (SELECT 1 FROM public.plan_steps)
                   OR EXISTS (SELECT 1 FROM public.plans) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0026_static_dag while plan DAG rows exist';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        counts = {
            table: int(
                bind.execute(sa.text(f"SELECT count(*) FROM public.{table}")).scalar_one()
            )
            for table in ("plans", "plan_steps", "plan_step_tasks", "plan_budget_ledger")
        }
        if any(count > 0 for count in counts.values()):
            raise RuntimeError(
                "cannot downgrade 0026_static_dag while plan DAG data exists "
                f"({counts})"
            )

    op.execute("DROP TRIGGER IF EXISTS trg_plan_budget_ledger_immutable_guard ON public.plan_budget_ledger")
    op.execute("DROP TRIGGER IF EXISTS trg_plan_budget_ledger_insert_guard ON public.plan_budget_ledger")
    op.execute("DROP TRIGGER IF EXISTS trg_plan_step_tasks_guard ON public.plan_step_tasks")
    op.execute("DROP TRIGGER IF EXISTS trg_plan_step_tasks_insert_guard ON public.plan_step_tasks")
    op.execute("DROP TRIGGER IF EXISTS trg_plan_steps_immutable_guard ON public.plan_steps")
    op.execute("DROP TRIGGER IF EXISTS trg_plan_steps_insert_guard ON public.plan_steps")
    op.execute("DROP TRIGGER IF EXISTS trg_plans_guard ON public.plans")
    op.execute("DROP TRIGGER IF EXISTS trg_plans_insert_guard ON public.plans")

    op.execute("DROP FUNCTION IF EXISTS public.plan_budget_ledger_immutable_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.plan_budget_ledger_insert_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.plan_step_tasks_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.plan_step_tasks_insert_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.plan_steps_immutable_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.plan_steps_insert_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.plans_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.plans_insert_guard()")

    op.drop_index("ix_plan_budget_ledger_step_row_id", table_name="plan_budget_ledger")
    op.drop_index("ix_plan_budget_ledger_company_request", table_name="plan_budget_ledger")
    op.drop_index("ix_plan_budget_ledger_task", table_name="plan_budget_ledger")
    op.drop_index("ix_plan_budget_ledger_plan_rev", table_name="plan_budget_ledger")
    op.drop_index("ix_plan_budget_ledger_request", table_name="plan_budget_ledger")
    op.drop_table("plan_budget_ledger")

    op.drop_index("ix_plan_step_tasks_step_row_id", table_name="plan_step_tasks")
    op.drop_index("ix_plan_step_tasks_plan_step", table_name="plan_step_tasks")
    op.drop_index("ix_plan_step_tasks_company_request", table_name="plan_step_tasks")
    op.drop_index("uq_plan_step_tasks_replaces_binding", table_name="plan_step_tasks")
    op.drop_index("uq_plan_step_tasks_one_active_per_step", table_name="plan_step_tasks")
    op.drop_table("plan_step_tasks")

    op.drop_index("ix_plan_steps_operation_id", table_name="plan_steps")
    op.drop_index("ix_plan_steps_capability_id", table_name="plan_steps")
    op.drop_index("ix_plan_steps_service_id", table_name="plan_steps")
    op.drop_index("ix_plan_steps_company_request", table_name="plan_steps")
    op.drop_index("ix_plan_steps_plan_row_id", table_name="plan_steps")
    op.drop_table("plan_steps")

    op.drop_index("ix_plans_requester_employee_id", table_name="plans")
    op.drop_index("ix_plans_owner_employee_id", table_name="plans")
    op.drop_index("ix_plans_request_revision_state", table_name="plans")
    op.drop_index("ix_plans_company_status", table_name="plans")
    op.drop_index("ix_plans_company_id", table_name="plans")
    op.drop_index("uq_plans_active_request", table_name="plans")
    op.drop_table("plans")
