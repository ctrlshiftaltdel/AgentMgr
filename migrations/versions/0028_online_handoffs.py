"""Create two-phase online handoff binding table (P4-3 / Issue #202).

Adds ``online_handoffs`` anchored to ``companies``, ``requests``, ``plans``,
``plan_steps``, ``employees``, ``business_operations``, ``tasks``, and
``plan_budget_ledger``:

* one handoff row per ``handoff_id`` (``hof_...``) with uppercase lifecycle
  status ``PENDING / BOUND / COMPLETED / EXPIRED / CANCELLED``;
* binds a unique write ``task_id`` and B2 ``payload_hash`` only on ``BOUND``;
* stores only ``sha256:`` digests (``intent_hash``, ``preview_hash``,
  ``payload_hash``) and verified ``evidence_refs`` -- never raw
  ``plan_state``, upstream responses, or credentials;
* enforces at most one open (``PENDING`` / ``BOUND``) handoff per write step
  and globally unique ``preview_task_id`` / ``preview_call_id`` / ``task_id`` /
  ``write_call_id`` / ``readback_task_id`` / ``readback_call_id`` bindings;
* ``BEFORE INSERT`` / ``BEFORE UPDATE`` / ``BEFORE DELETE`` triggers enforce
  initial ``PENDING``, identity/organization/revision/role/operation provenance,
  write-once binding columns, append-only ``evidence_refs``, irreversible status
  transitions, pre-binding expiry, succeeded-task evidence for ``preview_hash``
  and ``COMPLETED``, terminal-row immutability, and no deletion;
* the three ``*_call_id`` foreign keys and the ledger exact-match
  ``CONSTRAINT TRIGGER`` are ``DEFERRABLE INITIALLY DEFERRED`` so
  ``attach_read`` and ``authorize_call`` can pre-record call ids before PEP
  writes ``plan_budget_ledger`` in the same transaction; commit fails if any
  referenced ledger row is missing or mismatched on company, request, plan,
  revision, step, task, or call role.

Role separation prerequisite: trigger functions are intentionally invoker
functions (not ``SECURITY DEFINER``) with explicit ``public.`` references.  The
migration runs under a dedicated DDL role; the runtime application role must
not own DDL privileges (so it cannot disable triggers or modify guards) and
should hold only ``SELECT`` / ``INSERT`` / ``UPDATE`` on ``online_handoffs``.

Frozen migration: deliberately contains zero ``app.*`` imports so it can never
drift with active application code.

``downgrade`` locks ``public.online_handoffs`` in ``ACCESS EXCLUSIVE MODE`` and
refuses rollback if any row exists (both online and offline modes).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0028_online_handoffs"
down_revision: str | None = "0027_step_outputs"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_HANDOFF_ID_PATTERN = r"^hof_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_PLAN_ID_PATTERN = r"^plan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_STEP_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
_PRINCIPAL_PERSON_PATTERN = r"^prin_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_TOOL_NAME_PATTERN = r"^[a-z][a-z0-9_.-]{0,127}$"
_CALL_ID_PATTERN = r"^call_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SHA256_PREFIXED = r"^sha256:[a-f0-9]{64}$"
_ONLINE_HANDOFF_STATUSES_SQL = (
    "'PENDING', 'BOUND', 'COMPLETED', 'EXPIRED', 'CANCELLED'"
)

_ONLINE_HANDOFFS_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.online_handoffs_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    plan_row record;
    emp_row record;
    write_step_row record;
    preview_step_row record;
    readback_step_row record;
    op_row record;
    task_row record;
    binding_row record;
    expected_principal text;
    ev_elem jsonb;
    ev_text text;
BEGIN
    IF NEW.status IS DISTINCT FROM 'PENDING' THEN
        RAISE EXCEPTION
            'online_handoffs rows must start in PENDING status (got %)', NEW.status
            USING ERRCODE = 'restrict_violation';
    END IF;

    FOR ev_elem IN SELECT value FROM jsonb_array_elements(NEW.evidence_refs) LOOP
        IF jsonb_typeof(ev_elem) IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION
                'online_handoffs evidence_refs entries must be strings'
                USING ERRCODE = 'restrict_violation';
        END IF;
        ev_text := ev_elem #>> '{}';
        IF ev_text !~ '^evidence:[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
           OR lower(ev_text) LIKE 'evidence:test_double:%' THEN
            RAISE EXCEPTION
                'online_handoffs evidence_refs entry has invalid or disallowed format: %',
                ev_text
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    SELECT
        p.company_id,
        p.request_id,
        p.plan_id,
        p.revision,
        p.requester_principal_id,
        p.requester_employee_id
    INTO plan_row
    FROM public.plans AS p
    WHERE p.id = NEW.plan_row_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'online_handoffs references missing plan row %', NEW.plan_row_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF plan_row.company_id IS DISTINCT FROM NEW.company_id
       OR plan_row.request_id IS DISTINCT FROM NEW.request_id
       OR plan_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR plan_row.revision IS DISTINCT FROM NEW.revision
       OR plan_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id
       OR (plan_row.requester_employee_id IS NOT NULL
           AND plan_row.requester_employee_id IS DISTINCT FROM NEW.employee_id) THEN
        RAISE EXCEPTION
            'online_handoffs plan provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT e.id, e.company_id, e.status
    INTO emp_row
    FROM public.employees AS e
    WHERE e.id = NEW.employee_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'online_handoffs references missing employee %', NEW.employee_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    expected_principal := 'prin_' || CASE
        WHEN length(emp_row.id::text) < 4
            THEN lpad(emp_row.id::text, 4, '0')
        ELSE emp_row.id::text
    END;
    IF emp_row.company_id IS DISTINCT FROM NEW.company_id
       OR emp_row.status IS DISTINCT FROM 'active'
       OR expected_principal IS DISTINCT FROM NEW.requester_principal_id THEN
        RAISE EXCEPTION
            'online_handoffs employee provenance or principal mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        s.id,
        s.plan_row_id,
        s.company_id,
        s.request_id,
        s.plan_id,
        s.revision,
        s.step_id,
        s.call_role,
        s.service_id,
        s.operation_id
    INTO write_step_row
    FROM public.plan_steps AS s
    WHERE s.id = NEW.step_row_id;

    IF NOT FOUND
       OR write_step_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
       OR write_step_row.company_id IS DISTINCT FROM NEW.company_id
       OR write_step_row.request_id IS DISTINCT FROM NEW.request_id
       OR write_step_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR write_step_row.revision IS DISTINCT FROM NEW.revision
       OR write_step_row.step_id IS DISTINCT FROM NEW.step_id
       OR write_step_row.call_role IS DISTINCT FROM 'primary_write'
       OR write_step_row.operation_id IS DISTINCT FROM NEW.operation_id THEN
        RAISE EXCEPTION
            'online_handoffs write step provenance or role mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        s.id,
        s.plan_row_id,
        s.company_id,
        s.request_id,
        s.call_role,
        s.service_id,
        s.operation_id
    INTO preview_step_row
    FROM public.plan_steps AS s
    WHERE s.id = NEW.preview_step_row_id;

    IF NOT FOUND
       OR preview_step_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
       OR preview_step_row.company_id IS DISTINCT FROM NEW.company_id
       OR preview_step_row.request_id IS DISTINCT FROM NEW.request_id
       OR preview_step_row.call_role IS DISTINCT FROM 'preview'
       OR preview_step_row.service_id IS DISTINCT FROM write_step_row.service_id
       OR (preview_step_row.operation_id IS NOT NULL
           AND preview_step_row.operation_id IS DISTINCT FROM NEW.operation_id) THEN
        RAISE EXCEPTION
            'online_handoffs preview step provenance or role mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.readback_step_row_id IS NOT NULL THEN
        SELECT
            s.id,
            s.plan_row_id,
            s.company_id,
            s.request_id,
            s.call_role,
            s.service_id,
            s.operation_id
        INTO readback_step_row
        FROM public.plan_steps AS s
        WHERE s.id = NEW.readback_step_row_id;

        IF NOT FOUND
           OR readback_step_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
           OR readback_step_row.company_id IS DISTINCT FROM NEW.company_id
           OR readback_step_row.request_id IS DISTINCT FROM NEW.request_id
           OR readback_step_row.call_role IS DISTINCT FROM 'verify_readback'
           OR readback_step_row.service_id IS DISTINCT FROM write_step_row.service_id
           OR (readback_step_row.operation_id IS NOT NULL
               AND readback_step_row.operation_id IS DISTINCT FROM NEW.operation_id) THEN
            RAISE EXCEPTION
                'online_handoffs readback step provenance or role mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    SELECT o.id, o.company_id, o.service_id
    INTO op_row
    FROM public.business_operations AS o
    WHERE o.id = NEW.operation_id;

    IF NOT FOUND
       OR op_row.company_id IS DISTINCT FROM NEW.company_id
       OR op_row.service_id IS DISTINCT FROM write_step_row.service_id THEN
        RAISE EXCEPTION
            'online_handoffs business operation provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.preview_task_id IS NOT NULL THEN
        SELECT
            t.company_id,
            t.requester_principal_id,
            t.requester_employee_id,
            t.execution_mode,
            t.dispatch_mode,
            t.state,
            t.attempt,
            t.completed_at
        INTO task_row
        FROM public.tasks AS t
        WHERE t.task_id = NEW.preview_task_id;

        IF NOT FOUND
           OR task_row.company_id IS DISTINCT FROM NEW.company_id
           OR task_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id
           OR task_row.requester_employee_id IS DISTINCT FROM NEW.employee_id
           OR task_row.execution_mode IS DISTINCT FROM 'governed_resource_access'
           OR task_row.dispatch_mode IS DISTINCT FROM 'online' THEN
            RAISE EXCEPTION
                'online_handoffs preview task provenance mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;

        SELECT
            b.company_id,
            b.request_id,
            b.plan_row_id,
            b.plan_id,
            b.revision,
            b.step_row_id,
            b.call_role,
            b.binding_status
        INTO binding_row
        FROM public.plan_step_tasks AS b
        WHERE b.task_id = NEW.preview_task_id;

        IF NOT FOUND
           OR binding_row.company_id IS DISTINCT FROM NEW.company_id
           OR binding_row.request_id IS DISTINCT FROM NEW.request_id
           OR binding_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
           OR binding_row.plan_id IS DISTINCT FROM NEW.plan_id
           OR binding_row.revision IS DISTINCT FROM NEW.revision
           OR binding_row.step_row_id IS DISTINCT FROM NEW.preview_step_row_id
           OR binding_row.call_role IS DISTINCT FROM 'preview'
           OR binding_row.binding_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION
                'online_handoffs preview task requires active matching plan_step_tasks binding'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NEW.preview_hash IS NOT NULL
           AND (task_row.state IS DISTINCT FROM 'succeeded'
                OR task_row.attempt < 1
                OR task_row.completed_at IS NULL) THEN
            RAISE EXCEPTION
                'online_handoffs preview_hash requires succeeded preview task evidence'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
"""

_ONLINE_HANDOFFS_UPDATE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.online_handoffs_update_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    col_name text;
    changed boolean;
    idx integer;
    ev_elem jsonb;
    ev_text text;
    task_row record;
    binding_row record;
    write_state text;
    prior_readback_state text;
    preview_completed_at timestamptz;
BEGIN
    IF OLD.status IN ('COMPLETED', 'EXPIRED', 'CANCELLED') THEN
        RAISE EXCEPTION
            'online_handoffs terminal row is immutable (status=%)', OLD.status
            USING ERRCODE = 'restrict_violation';
    END IF;

    FOR col_name IN
        SELECT unnest(ARRAY[
            'id',
            'handoff_id',
            'company_id',
            'request_id',
            'plan_row_id',
            'step_row_id',
            'preview_step_row_id',
            'readback_step_row_id',
            'employee_id',
            'operation_id',
            'plan_id',
            'revision',
            'step_id',
            'requester_principal_id',
            'tool_name',
            'object_version',
            'intent_hash',
            'created_at',
            'expires_at'
        ]::text[])
    LOOP
        EXECUTE format('SELECT ($1.%I IS DISTINCT FROM $2.%I)', col_name, col_name)
        INTO changed USING NEW, OLD;
        IF changed THEN
            RAISE EXCEPTION
                'online_handoffs column is immutable: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    FOR col_name IN
        SELECT unnest(ARRAY[
            'preview_task_id',
            'preview_call_id',
            'preview_hash',
            'preview_expires_at',
            'task_id',
            'payload_hash',
            'bound_at',
            'write_call_id',
            'completed_at',
            'closed_at',
            'close_reason'
        ]::text[])
    LOOP
        EXECUTE format(
            'SELECT ($2.%I IS NOT NULL AND $1.%I IS DISTINCT FROM $2.%I)',
            col_name, col_name, col_name
        )
        INTO changed USING NEW, OLD;
        IF changed THEN
            RAISE EXCEPTION
                'online_handoffs binding column is write-once: %', col_name
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    IF OLD.readback_task_id IS NOT NULL
       AND (NEW.readback_task_id IS DISTINCT FROM OLD.readback_task_id
            OR NEW.readback_call_id IS DISTINCT FROM OLD.readback_call_id) THEN
        IF OLD.status IS DISTINCT FROM 'BOUND'
           OR NEW.status IS DISTINCT FROM 'BOUND'
           OR NEW.readback_task_id IS NULL
           OR NEW.readback_call_id IS NULL
           OR NEW.readback_task_id IS NOT DISTINCT FROM OLD.readback_task_id
           OR NEW.readback_call_id IS NOT DISTINCT FROM OLD.readback_call_id THEN
            RAISE EXCEPTION
                'online_handoffs readback binding can only be replaced by a new task and call_id while BOUND'
                USING ERRCODE = 'restrict_violation';
        END IF;
        SELECT t.state
        INTO prior_readback_state
        FROM public.tasks AS t
        WHERE t.task_id = OLD.readback_task_id;
        IF NOT FOUND
           OR prior_readback_state NOT IN ('failed', 'timed_out', 'cancelled')
           OR EXISTS (
               SELECT 1
               FROM public.task_leases AS l
               WHERE l.task_id = OLD.readback_task_id
                 AND l.released_at IS NULL
           )
           OR EXISTS (
               SELECT 1
               FROM public.task_attempts AS a
               WHERE a.task_id = OLD.readback_task_id
                 AND a.ended_at IS NULL
           ) THEN
            RAISE EXCEPTION
                'online_handoffs readback retry requires prior readback task to be terminally failed, timed_out, or cancelled with no active lease or open attempt'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NOT (
            (OLD.status = 'PENDING' AND NEW.status IN ('BOUND', 'EXPIRED', 'CANCELLED'))
            OR (OLD.status = 'BOUND' AND NEW.status IN ('COMPLETED', 'EXPIRED', 'CANCELLED'))
        ) THEN
            RAISE EXCEPTION
                'online_handoffs invalid status transition: % -> %',
                OLD.status, NEW.status
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    IF jsonb_array_length(NEW.evidence_refs) < jsonb_array_length(OLD.evidence_refs) THEN
        RAISE EXCEPTION
            'online_handoffs evidence_refs is append-only (cannot shrink)'
            USING ERRCODE = 'restrict_violation';
    END IF;

    FOR idx IN 0 .. jsonb_array_length(OLD.evidence_refs) - 1 LOOP
        IF (NEW.evidence_refs -> idx) IS DISTINCT FROM (OLD.evidence_refs -> idx) THEN
            RAISE EXCEPTION
                'online_handoffs evidence_refs is append-only (existing entries immutable)'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    FOR ev_elem IN SELECT value FROM jsonb_array_elements(NEW.evidence_refs) LOOP
        IF jsonb_typeof(ev_elem) IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION
                'online_handoffs evidence_refs entries must be strings'
                USING ERRCODE = 'restrict_violation';
        END IF;
        ev_text := ev_elem #>> '{}';
        IF ev_text !~ '^evidence:[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
           OR lower(ev_text) LIKE 'evidence:test_double:%' THEN
            RAISE EXCEPTION
                'online_handoffs evidence_refs entry has invalid or disallowed format: %',
                ev_text
                USING ERRCODE = 'restrict_violation';
        END IF;
    END LOOP;

    IF NEW.status = 'BOUND' AND OLD.status = 'PENDING' THEN
        IF NEW.bound_at >= OLD.expires_at THEN
            RAISE EXCEPTION
                'online_handoffs cannot transition PENDING -> BOUND at or after expires_at'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.bound_at >= NEW.preview_expires_at THEN
            RAISE EXCEPTION
                'online_handoffs cannot transition PENDING -> BOUND at or after preview_expires_at'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    IF NEW.preview_task_id IS NOT NULL
       AND (OLD.preview_task_id IS NULL
            OR (NEW.preview_hash IS NOT NULL AND OLD.preview_hash IS NULL)
            OR NEW.status = 'COMPLETED') THEN
        SELECT
            t.company_id,
            t.requester_principal_id,
            t.requester_employee_id,
            t.execution_mode,
            t.dispatch_mode,
            t.state,
            t.attempt,
            t.completed_at
        INTO task_row
        FROM public.tasks AS t
        WHERE t.task_id = NEW.preview_task_id;

        IF NOT FOUND
           OR task_row.company_id IS DISTINCT FROM NEW.company_id
           OR task_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id
           OR task_row.requester_employee_id IS DISTINCT FROM NEW.employee_id
           OR task_row.execution_mode IS DISTINCT FROM 'governed_resource_access'
           OR task_row.dispatch_mode IS DISTINCT FROM 'online' THEN
            RAISE EXCEPTION
                'online_handoffs preview task provenance mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;

        SELECT
            b.company_id,
            b.request_id,
            b.plan_row_id,
            b.plan_id,
            b.revision,
            b.step_row_id,
            b.call_role,
            b.binding_status
        INTO binding_row
        FROM public.plan_step_tasks AS b
        WHERE b.task_id = NEW.preview_task_id;

        IF NOT FOUND
           OR binding_row.company_id IS DISTINCT FROM NEW.company_id
           OR binding_row.request_id IS DISTINCT FROM NEW.request_id
           OR binding_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
           OR binding_row.plan_id IS DISTINCT FROM NEW.plan_id
           OR binding_row.revision IS DISTINCT FROM NEW.revision
           OR binding_row.step_row_id IS DISTINCT FROM NEW.preview_step_row_id
           OR binding_row.call_role IS DISTINCT FROM 'preview'
           OR binding_row.binding_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION
                'online_handoffs preview task requires active matching plan_step_tasks binding'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF (NEW.preview_hash IS NOT NULL AND OLD.preview_hash IS NULL)
           OR NEW.status = 'COMPLETED' THEN
            IF task_row.state IS DISTINCT FROM 'succeeded'
               OR task_row.attempt < 1
               OR task_row.completed_at IS NULL THEN
                RAISE EXCEPTION
                    'online_handoffs requires succeeded preview task evidence'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;

    IF NEW.task_id IS NOT NULL
       AND (OLD.task_id IS NULL OR NEW.status = 'COMPLETED') THEN
        SELECT
            t.company_id,
            t.requester_principal_id,
            t.requester_employee_id,
            t.execution_mode,
            t.dispatch_mode,
            t.payload_hash,
            t.state,
            t.attempt,
            t.created_at,
            t.completed_at
        INTO task_row
        FROM public.tasks AS t
        WHERE t.task_id = NEW.task_id;

        IF NOT FOUND
           OR task_row.company_id IS DISTINCT FROM NEW.company_id
           OR task_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id
           OR task_row.requester_employee_id IS DISTINCT FROM NEW.employee_id
           OR task_row.execution_mode IS DISTINCT FROM 'governed_resource_access'
           OR task_row.dispatch_mode IS DISTINCT FROM 'online'
           OR task_row.payload_hash IS DISTINCT FROM NEW.payload_hash THEN
            RAISE EXCEPTION
                'online_handoffs write task provenance or payload_hash mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF OLD.task_id IS NULL THEN
            SELECT pt.completed_at
            INTO preview_completed_at
            FROM public.tasks AS pt
            WHERE pt.task_id = NEW.preview_task_id;
            IF task_row.created_at < NEW.created_at
               OR (preview_completed_at IS NOT NULL
                   AND task_row.created_at < preview_completed_at) THEN
                RAISE EXCEPTION
                    'online_handoffs write task cannot predate handoff creation or preview completion'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;

        SELECT
            b.company_id,
            b.request_id,
            b.plan_row_id,
            b.plan_id,
            b.revision,
            b.step_row_id,
            b.step_id,
            b.call_role,
            b.binding_status
        INTO binding_row
        FROM public.plan_step_tasks AS b
        WHERE b.task_id = NEW.task_id;

        IF NOT FOUND
           OR binding_row.company_id IS DISTINCT FROM NEW.company_id
           OR binding_row.request_id IS DISTINCT FROM NEW.request_id
           OR binding_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
           OR binding_row.plan_id IS DISTINCT FROM NEW.plan_id
           OR binding_row.revision IS DISTINCT FROM NEW.revision
           OR binding_row.step_row_id IS DISTINCT FROM NEW.step_row_id
           OR binding_row.step_id IS DISTINCT FROM NEW.step_id
           OR binding_row.call_role IS DISTINCT FROM 'primary_write'
           OR binding_row.binding_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION
                'online_handoffs write task requires active matching plan_step_tasks binding'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NEW.status = 'COMPLETED' THEN
            IF task_row.state IS DISTINCT FROM 'succeeded'
               OR task_row.attempt < 1
               OR task_row.completed_at IS NULL THEN
                RAISE EXCEPTION
                    'online_handoffs COMPLETED requires succeeded write task evidence'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;

    IF NEW.readback_task_id IS NOT NULL
       AND (OLD.readback_task_id IS DISTINCT FROM NEW.readback_task_id
            OR NEW.status = 'COMPLETED') THEN
        SELECT
            t.company_id,
            t.requester_principal_id,
            t.requester_employee_id,
            t.execution_mode,
            t.dispatch_mode,
            t.state,
            t.attempt,
            t.completed_at
        INTO task_row
        FROM public.tasks AS t
        WHERE t.task_id = NEW.readback_task_id;

        IF NOT FOUND
           OR task_row.company_id IS DISTINCT FROM NEW.company_id
           OR task_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id
           OR task_row.requester_employee_id IS DISTINCT FROM NEW.employee_id
           OR task_row.execution_mode IS DISTINCT FROM 'governed_resource_access'
           OR task_row.dispatch_mode IS DISTINCT FROM 'online' THEN
            RAISE EXCEPTION
                'online_handoffs readback task provenance mismatch'
                USING ERRCODE = 'restrict_violation';
        END IF;

        SELECT
            b.company_id,
            b.request_id,
            b.plan_row_id,
            b.plan_id,
            b.revision,
            b.step_row_id,
            b.call_role,
            b.binding_status
        INTO binding_row
        FROM public.plan_step_tasks AS b
        WHERE b.task_id = NEW.readback_task_id;

        IF NOT FOUND
           OR binding_row.company_id IS DISTINCT FROM NEW.company_id
           OR binding_row.request_id IS DISTINCT FROM NEW.request_id
           OR binding_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
           OR binding_row.plan_id IS DISTINCT FROM NEW.plan_id
           OR binding_row.revision IS DISTINCT FROM NEW.revision
           OR binding_row.step_row_id IS DISTINCT FROM NEW.readback_step_row_id
           OR binding_row.call_role IS DISTINCT FROM 'verify_readback'
           OR binding_row.binding_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION
                'online_handoffs readback task requires active matching plan_step_tasks binding'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NEW.status = 'COMPLETED' THEN
            IF task_row.state IS DISTINCT FROM 'succeeded'
               OR task_row.attempt < 1
               OR task_row.completed_at IS NULL THEN
                RAISE EXCEPTION
                    'online_handoffs COMPLETED requires succeeded readback task evidence'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;

    IF NEW.status IN ('EXPIRED', 'CANCELLED') THEN
        IF NEW.write_call_id IS NOT NULL THEN
            RAISE EXCEPTION
                'online_handoffs cannot close as % after write_call_id is recorded',
                NEW.status
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.task_id IS NOT NULL THEN
            SELECT t.state INTO write_state
            FROM public.tasks AS t
            WHERE t.task_id = NEW.task_id;
            IF write_state IN (
                'dispatched',
                'running',
                'verifying',
                'cancel_requested',
                'succeeded',
                'partial_success',
                'unknown',
                'timed_out',
                'needs_human'
            ) THEN
                RAISE EXCEPTION
                    'online_handoffs cannot close as % while write task state is %',
                    NEW.status, write_state
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
"""

_ONLINE_HANDOFFS_DELETE_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.online_handoffs_delete_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'online_handoffs rows cannot be deleted'
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""

_ONLINE_HANDOFFS_LEDGER_BINDING_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.online_handoffs_ledger_binding_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    ledger_row record;
    expected_step_id text;
BEGIN
    IF NEW.preview_call_id IS NULL
       AND NEW.write_call_id IS NULL
       AND NEW.readback_call_id IS NULL THEN
        RETURN NULL;
    END IF;

    IF NEW.preview_call_id IS NOT NULL THEN
        SELECT s.step_id INTO expected_step_id
        FROM public.plan_steps AS s
        WHERE s.id = NEW.preview_step_row_id;

        SELECT
            l.company_id,
            l.request_id,
            l.plan_row_id,
            l.plan_id,
            l.revision,
            l.step_row_id,
            l.step_id,
            l.task_id,
            l.call_role
        INTO ledger_row
        FROM public.plan_budget_ledger AS l
        WHERE l.call_id = NEW.preview_call_id;

        IF NOT FOUND
           OR ledger_row.company_id IS DISTINCT FROM NEW.company_id
           OR ledger_row.request_id IS DISTINCT FROM NEW.request_id
           OR ledger_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
           OR ledger_row.plan_id IS DISTINCT FROM NEW.plan_id
           OR ledger_row.revision IS DISTINCT FROM NEW.revision
           OR ledger_row.step_row_id IS DISTINCT FROM NEW.preview_step_row_id
           OR ledger_row.step_id IS DISTINCT FROM expected_step_id
           OR ledger_row.task_id IS DISTINCT FROM NEW.preview_task_id
           OR ledger_row.call_role IS DISTINCT FROM 'preview' THEN
            RAISE EXCEPTION
                'online_handoffs preview_call_id does not match plan_budget_ledger binding'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    IF NEW.write_call_id IS NOT NULL THEN
        SELECT
            l.company_id,
            l.request_id,
            l.plan_row_id,
            l.plan_id,
            l.revision,
            l.step_row_id,
            l.step_id,
            l.task_id,
            l.call_role
        INTO ledger_row
        FROM public.plan_budget_ledger AS l
        WHERE l.call_id = NEW.write_call_id;

        IF NOT FOUND
           OR ledger_row.company_id IS DISTINCT FROM NEW.company_id
           OR ledger_row.request_id IS DISTINCT FROM NEW.request_id
           OR ledger_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
           OR ledger_row.plan_id IS DISTINCT FROM NEW.plan_id
           OR ledger_row.revision IS DISTINCT FROM NEW.revision
           OR ledger_row.step_row_id IS DISTINCT FROM NEW.step_row_id
           OR ledger_row.step_id IS DISTINCT FROM NEW.step_id
           OR ledger_row.task_id IS DISTINCT FROM NEW.task_id
           OR ledger_row.call_role IS DISTINCT FROM 'primary_write' THEN
            RAISE EXCEPTION
                'online_handoffs write_call_id does not match plan_budget_ledger binding'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    IF NEW.readback_call_id IS NOT NULL THEN
        SELECT s.step_id INTO expected_step_id
        FROM public.plan_steps AS s
        WHERE s.id = NEW.readback_step_row_id;

        SELECT
            l.company_id,
            l.request_id,
            l.plan_row_id,
            l.plan_id,
            l.revision,
            l.step_row_id,
            l.step_id,
            l.task_id,
            l.call_role
        INTO ledger_row
        FROM public.plan_budget_ledger AS l
        WHERE l.call_id = NEW.readback_call_id;

        IF NOT FOUND
           OR ledger_row.company_id IS DISTINCT FROM NEW.company_id
           OR ledger_row.request_id IS DISTINCT FROM NEW.request_id
           OR ledger_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
           OR ledger_row.plan_id IS DISTINCT FROM NEW.plan_id
           OR ledger_row.revision IS DISTINCT FROM NEW.revision
           OR ledger_row.step_row_id IS DISTINCT FROM NEW.readback_step_row_id
           OR ledger_row.step_id IS DISTINCT FROM expected_step_id
           OR ledger_row.task_id IS DISTINCT FROM NEW.readback_task_id
           OR ledger_row.call_role IS DISTINCT FROM 'verify_readback' THEN
            RAISE EXCEPTION
                'online_handoffs readback_call_id does not match plan_budget_ledger binding'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    RETURN NULL;
END;
$$;
"""


def upgrade() -> None:
    op.create_table(
        "online_handoffs",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("handoff_id", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'PENDING'"),
        ),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_row_id", sa.BigInteger(), nullable=False),
        sa.Column("step_row_id", sa.BigInteger(), nullable=False),
        sa.Column("preview_step_row_id", sa.BigInteger(), nullable=False),
        sa.Column("readback_step_row_id", sa.BigInteger(), nullable=True),
        sa.Column("employee_id", sa.BigInteger(), nullable=False),
        sa.Column("operation_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_id", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("step_id", sa.Text(), nullable=False),
        sa.Column("requester_principal_id", sa.Text(), nullable=False),
        sa.Column("tool_name", sa.Text(), nullable=False),
        sa.Column("object_version", sa.Text(), nullable=False),
        sa.Column("intent_hash", sa.Text(), nullable=False),
        sa.Column("preview_task_id", sa.Text(), nullable=True),
        sa.Column("preview_call_id", sa.Text(), nullable=True),
        sa.Column("preview_hash", sa.Text(), nullable=True),
        sa.Column("preview_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("task_id", sa.Text(), nullable=True),
        sa.Column("payload_hash", sa.Text(), nullable=True),
        sa.Column("bound_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("write_call_id", sa.Text(), nullable=True),
        sa.Column("readback_task_id", sa.Text(), nullable=True),
        sa.Column("readback_call_id", sa.Text(), nullable=True),
        sa.Column(
            "evidence_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("close_reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_online_handoffs"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_request_company",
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
            name="fk_online_handoffs_plan_identity",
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
            name="fk_online_handoffs_write_step_identity",
        ),
        sa.ForeignKeyConstraint(
            ["preview_step_row_id"],
            ["plan_steps.id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_preview_step_row_id",
        ),
        sa.ForeignKeyConstraint(
            ["readback_step_row_id"],
            ["plan_steps.id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_readback_step_row_id",
        ),
        sa.ForeignKeyConstraint(
            ["employee_id"],
            ["employees.id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_employee_id_employees",
        ),
        sa.ForeignKeyConstraint(
            ["operation_id", "company_id"],
            ["business_operations.id", "business_operations.company_id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_operation_company",
        ),
        sa.ForeignKeyConstraint(
            ["preview_task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_preview_task_id_tasks",
        ),
        sa.ForeignKeyConstraint(
            ["preview_call_id"],
            ["plan_budget_ledger.call_id"],
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
            name="fk_online_handoffs_preview_call_id_ledger",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_task_id_tasks",
        ),
        sa.ForeignKeyConstraint(
            ["write_call_id"],
            ["plan_budget_ledger.call_id"],
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
            name="fk_online_handoffs_write_call_id_ledger",
        ),
        sa.ForeignKeyConstraint(
            ["readback_task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_readback_task_id_tasks",
        ),
        sa.ForeignKeyConstraint(
            ["readback_call_id"],
            ["plan_budget_ledger.call_id"],
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
            name="fk_online_handoffs_readback_call_id_ledger",
        ),
        sa.UniqueConstraint("handoff_id", name="uq_online_handoffs_handoff_id"),
        sa.UniqueConstraint(
            "preview_task_id", name="uq_online_handoffs_preview_task_id"
        ),
        sa.UniqueConstraint(
            "preview_call_id", name="uq_online_handoffs_preview_call_id"
        ),
        sa.UniqueConstraint("task_id", name="uq_online_handoffs_task_id"),
        sa.UniqueConstraint("write_call_id", name="uq_online_handoffs_write_call_id"),
        sa.UniqueConstraint(
            "readback_task_id", name="uq_online_handoffs_readback_task_id"
        ),
        sa.UniqueConstraint(
            "readback_call_id", name="uq_online_handoffs_readback_call_id"
        ),
        sa.CheckConstraint(
            f"handoff_id ~ '{_HANDOFF_ID_PATTERN}'",
            name=op.f("ck_online_handoffs_handoff_id_format"),
        ),
        sa.CheckConstraint(
            f"status IN ({_ONLINE_HANDOFF_STATUSES_SQL})",
            name=op.f("ck_online_handoffs_status_allowed"),
        ),
        sa.CheckConstraint(
            f"plan_id ~ '{_PLAN_ID_PATTERN}'",
            name=op.f("ck_online_handoffs_plan_id_format"),
        ),
        sa.CheckConstraint(
            "revision >= 1",
            name=op.f("ck_online_handoffs_revision_positive"),
        ),
        sa.CheckConstraint(
            f"step_id ~ '{_STEP_ID_PATTERN}'",
            name=op.f("ck_online_handoffs_step_id_format"),
        ),
        sa.CheckConstraint(
            f"requester_principal_id ~ '{_PRINCIPAL_PERSON_PATTERN}'",
            name=op.f("ck_online_handoffs_requester_principal_format"),
        ),
        sa.CheckConstraint(
            f"tool_name ~ '{_TOOL_NAME_PATTERN}'",
            name=op.f("ck_online_handoffs_tool_name_format"),
        ),
        sa.CheckConstraint(
            "length(trim(object_version)) > 0 AND length(object_version) <= 255",
            name=op.f("ck_online_handoffs_object_version_bounds"),
        ),
        sa.CheckConstraint(
            f"intent_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_online_handoffs_intent_hash_format"),
        ),
        sa.CheckConstraint(
            f"preview_call_id IS NULL OR preview_call_id ~ '{_CALL_ID_PATTERN}'",
            name=op.f("ck_online_handoffs_preview_call_id_format"),
        ),
        sa.CheckConstraint(
            f"preview_hash IS NULL OR preview_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_online_handoffs_preview_hash_format"),
        ),
        sa.CheckConstraint(
            f"payload_hash IS NULL OR payload_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_online_handoffs_payload_hash_format"),
        ),
        sa.CheckConstraint(
            f"write_call_id IS NULL OR write_call_id ~ '{_CALL_ID_PATTERN}'",
            name=op.f("ck_online_handoffs_write_call_id_format"),
        ),
        sa.CheckConstraint(
            f"readback_call_id IS NULL OR readback_call_id ~ '{_CALL_ID_PATTERN}'",
            name=op.f("ck_online_handoffs_readback_call_id_format"),
        ),
        sa.CheckConstraint(
            "close_reason IS NULL OR "
            "(length(trim(close_reason)) > 0 AND length(close_reason) <= 500)",
            name=op.f("ck_online_handoffs_close_reason_bounds"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' "
            "AND jsonb_array_length(evidence_refs) <= 100",
            name=op.f("ck_online_handoffs_evidence_refs_array"),
        ),
        sa.CheckConstraint(
            "preview_step_row_id <> step_row_id "
            "AND (readback_step_row_id IS NULL OR "
            "(readback_step_row_id <> step_row_id "
            "AND readback_step_row_id <> preview_step_row_id))",
            name=op.f("ck_online_handoffs_distinct_steps"),
        ),
        sa.CheckConstraint(
            "(preview_task_id IS NULL OR task_id IS NULL OR preview_task_id <> task_id) "
            "AND (preview_task_id IS NULL OR readback_task_id IS NULL "
            "OR preview_task_id <> readback_task_id) "
            "AND (task_id IS NULL OR readback_task_id IS NULL "
            "OR task_id <> readback_task_id)",
            name=op.f("ck_online_handoffs_distinct_tasks"),
        ),
        sa.CheckConstraint(
            "(preview_call_id IS NULL OR write_call_id IS NULL "
            "OR preview_call_id <> write_call_id) "
            "AND (preview_call_id IS NULL OR readback_call_id IS NULL "
            "OR preview_call_id <> readback_call_id) "
            "AND (write_call_id IS NULL OR readback_call_id IS NULL "
            "OR write_call_id <> readback_call_id)",
            name=op.f("ck_online_handoffs_distinct_calls"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name=op.f("ck_online_handoffs_expires_after_created"),
        ),
        sa.CheckConstraint(
            "preview_expires_at IS NULL OR preview_expires_at > created_at",
            name=op.f("ck_online_handoffs_preview_expires_after_created"),
        ),
        sa.CheckConstraint(
            "bound_at IS NULL OR bound_at >= created_at",
            name=op.f("ck_online_handoffs_bound_after_created"),
        ),
        sa.CheckConstraint(
            "completed_at IS NULL OR (bound_at IS NOT NULL AND completed_at >= bound_at)",
            name=op.f("ck_online_handoffs_completed_after_bound"),
        ),
        sa.CheckConstraint(
            "closed_at IS NULL OR completed_at IS NULL OR closed_at >= completed_at",
            name=op.f("ck_online_handoffs_closed_after_completed"),
        ),
        sa.CheckConstraint(
            "closed_at IS NULL OR closed_at >= created_at",
            name=op.f("ck_online_handoffs_closed_after_created"),
        ),
        sa.CheckConstraint(
            "(preview_call_id IS NULL OR preview_task_id IS NOT NULL) "
            "AND ((preview_hash IS NULL) = (preview_expires_at IS NULL)) "
            "AND (preview_hash IS NULL OR "
            "(preview_task_id IS NOT NULL AND preview_call_id IS NOT NULL))",
            name=op.f("ck_online_handoffs_preview_binding_coherence"),
        ),
        sa.CheckConstraint(
            "((task_id IS NULL) = (payload_hash IS NULL)) "
            "AND ((task_id IS NULL) = (bound_at IS NULL)) "
            "AND (write_call_id IS NULL OR task_id IS NOT NULL)",
            name=op.f("ck_online_handoffs_write_binding_coherence"),
        ),
        sa.CheckConstraint(
            "(readback_task_id IS NULL OR "
            "(readback_step_row_id IS NOT NULL AND task_id IS NOT NULL)) "
            "AND (readback_call_id IS NULL OR readback_task_id IS NOT NULL)",
            name=op.f("ck_online_handoffs_readback_binding_coherence"),
        ),
        sa.CheckConstraint(
            "status <> 'PENDING' OR ("
            "task_id IS NULL AND payload_hash IS NULL AND bound_at IS NULL "
            "AND write_call_id IS NULL AND readback_task_id IS NULL "
            "AND readback_call_id IS NULL AND completed_at IS NULL "
            "AND closed_at IS NULL AND close_reason IS NULL)",
            name=op.f("ck_online_handoffs_pending_state_fields"),
        ),
        sa.CheckConstraint(
            "status <> 'BOUND' OR ("
            "preview_task_id IS NOT NULL AND preview_call_id IS NOT NULL "
            "AND preview_hash IS NOT NULL AND preview_expires_at IS NOT NULL "
            "AND task_id IS NOT NULL AND payload_hash IS NOT NULL "
            "AND bound_at IS NOT NULL AND completed_at IS NULL "
            "AND closed_at IS NULL AND close_reason IS NULL)",
            name=op.f("ck_online_handoffs_bound_state_fields"),
        ),
        sa.CheckConstraint(
            "status <> 'COMPLETED' OR ("
            "preview_task_id IS NOT NULL AND preview_call_id IS NOT NULL "
            "AND preview_hash IS NOT NULL AND preview_expires_at IS NOT NULL "
            "AND task_id IS NOT NULL AND payload_hash IS NOT NULL "
            "AND bound_at IS NOT NULL AND write_call_id IS NOT NULL "
            "AND (readback_step_row_id IS NULL OR "
            "(readback_task_id IS NOT NULL AND readback_call_id IS NOT NULL)) "
            "AND completed_at IS NOT NULL "
            "AND (closed_at IS NULL OR closed_at >= completed_at) "
            "AND close_reason IS NULL "
            "AND jsonb_array_length(evidence_refs) >= 1)",
            name=op.f("ck_online_handoffs_completed_state_fields"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('EXPIRED', 'CANCELLED') OR ("
            "completed_at IS NULL AND closed_at IS NOT NULL "
            "AND close_reason IS NOT NULL AND length(trim(close_reason)) > 0)",
            name=op.f("ck_online_handoffs_closed_state_fields"),
        ),
    )
    op.create_index(
        "uq_online_handoffs_one_open_per_step",
        "online_handoffs",
        ["step_row_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('PENDING', 'BOUND')"),
    )
    op.create_index(
        "ix_online_handoffs_company_status",
        "online_handoffs",
        ["company_id", "status"],
    )
    op.create_index(
        "ix_online_handoffs_company_request",
        "online_handoffs",
        ["company_id", "request_id"],
    )
    op.create_index(
        "ix_online_handoffs_plan_row_id",
        "online_handoffs",
        ["plan_row_id"],
    )
    op.create_index(
        "ix_online_handoffs_employee_status",
        "online_handoffs",
        ["employee_id", "status"],
    )
    op.create_index(
        "ix_online_handoffs_operation_id",
        "online_handoffs",
        ["operation_id"],
    )
    op.create_index(
        "ix_online_handoffs_preview_step_row_id",
        "online_handoffs",
        ["preview_step_row_id"],
    )
    op.create_index(
        "ix_online_handoffs_readback_step_row_id",
        "online_handoffs",
        ["readback_step_row_id"],
        postgresql_where=sa.text("readback_step_row_id IS NOT NULL"),
    )
    op.create_index(
        "ix_online_handoffs_expires_at",
        "online_handoffs",
        ["expires_at"],
        postgresql_where=sa.text("status = 'PENDING'"),
    )

    op.execute(_ONLINE_HANDOFFS_INSERT_GUARD_FN)
    op.execute(_ONLINE_HANDOFFS_UPDATE_GUARD_FN)
    op.execute(_ONLINE_HANDOFFS_DELETE_GUARD_FN)
    op.execute(_ONLINE_HANDOFFS_LEDGER_BINDING_GUARD_FN)

    op.execute(
        "CREATE TRIGGER trg_online_handoffs_insert_guard "
        "BEFORE INSERT ON public.online_handoffs "
        "FOR EACH ROW EXECUTE FUNCTION public.online_handoffs_insert_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_online_handoffs_update_guard "
        "BEFORE UPDATE ON public.online_handoffs "
        "FOR EACH ROW EXECUTE FUNCTION public.online_handoffs_update_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_online_handoffs_delete_guard "
        "BEFORE DELETE ON public.online_handoffs "
        "FOR EACH ROW EXECUTE FUNCTION public.online_handoffs_delete_guard()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER trg_online_handoffs_ledger_binding_guard "
        "AFTER INSERT OR UPDATE ON public.online_handoffs "
        "DEFERRABLE INITIALLY DEFERRED "
        "FOR EACH ROW EXECUTE FUNCTION public.online_handoffs_ledger_binding_guard()"
    )


def downgrade() -> None:
    op.execute("LOCK TABLE public.online_handoffs IN ACCESS EXCLUSIVE MODE")

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM public.online_handoffs) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0028_online_handoffs while online_handoffs rows exist';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        count = int(
            bind.execute(
                sa.text("SELECT count(*) FROM public.online_handoffs")
            ).scalar_one()
        )
        if count > 0:
            raise RuntimeError(
                "cannot downgrade 0028_online_handoffs while online_handoffs data exists "
                f"(count={count})"
            )

    op.execute(
        "DROP TRIGGER IF EXISTS trg_online_handoffs_ledger_binding_guard "
        "ON public.online_handoffs"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_online_handoffs_delete_guard "
        "ON public.online_handoffs"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_online_handoffs_update_guard "
        "ON public.online_handoffs"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_online_handoffs_insert_guard "
        "ON public.online_handoffs"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.online_handoffs_ledger_binding_guard()"
    )
    op.execute("DROP FUNCTION IF EXISTS public.online_handoffs_delete_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.online_handoffs_update_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.online_handoffs_insert_guard()")

    op.drop_index("ix_online_handoffs_expires_at", table_name="online_handoffs")
    op.drop_index(
        "ix_online_handoffs_readback_step_row_id", table_name="online_handoffs"
    )
    op.drop_index(
        "ix_online_handoffs_preview_step_row_id", table_name="online_handoffs"
    )
    op.drop_index("ix_online_handoffs_operation_id", table_name="online_handoffs")
    op.drop_index("ix_online_handoffs_employee_status", table_name="online_handoffs")
    op.drop_index("ix_online_handoffs_plan_row_id", table_name="online_handoffs")
    op.drop_index("ix_online_handoffs_company_request", table_name="online_handoffs")
    op.drop_index("ix_online_handoffs_company_status", table_name="online_handoffs")
    op.drop_index(
        "uq_online_handoffs_one_open_per_step", table_name="online_handoffs"
    )
    op.drop_table("online_handoffs")
