"""Create immutable verified step output snapshots table (P4-2 / Issue #200).

Adds ``step_outputs`` anchored to ``requests``, ``plans``, ``plan_steps``,
``plan_step_tasks``, ``tasks``, and ``plan_budget_ledger``:
* one immutable snapshot per ``step_row_id``, ``task_id``, and ``call_id``;
* ``BEFORE INSERT`` trigger validates provenance, published company-scoped
  source contract (``internal.reimbursement@1.0.0`` /
  ``reimbursement.claim.create_and_submit@1.0.0``), active step-task binding,
  succeeded non-test-double task + verifier id/version + matching verification
  evidence, one billed call in ``plan_budget_ledger`` with matching succeeded
  ``task_attempts`` row, exact ``output_schema`` / ``internal`` classification /
  positive integer ``claim_id`` bound to ``result_claim_<id>``, and active
  company-matched ``expense_claims`` owner;
* ``BEFORE UPDATE OR DELETE`` trigger enforces strict immutability.

Frozen migration: deliberately contains zero ``app.*`` imports so it can never
drift with active application code.

``downgrade`` locks ``public.step_outputs`` in ``ACCESS EXCLUSIVE MODE`` and
refuses rollback if any row exists (both online and offline modes).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0027_step_outputs"
down_revision: str | None = "0026_static_dag"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_PLAN_ID_PATTERN = r"^plan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_STEP_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
_TASK_ID_PATTERN = r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_CALL_ID_PATTERN = r"^call_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_REQUESTER_PRINCIPAL_PATTERN = r"^(prin|svc)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_VERIFIER_ID_PATTERN = r"^ver_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_RESULT_REF_PATTERN = r"^result_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SEMVER_PATTERN = r"^[0-9]+\.[0-9]+\.[0-9]+$"
_SHA256_HEX = r"^[a-f0-9]{64}$"
_SHA256_PREFIXED = r"^sha256:[a-f0-9]{64}$"

_STEP_OUTPUTS_INSERT_GUARD_FN = r"""
CREATE OR REPLACE FUNCTION public.step_outputs_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    plan_row record;
    step_row record;
    service_row record;
    cap_row record;
    binding_row record;
    task_row record;
    ledger_row record;
    attempt_row record;
    claim_row record;
    ev_elem jsonb;
    ev_text text;
    has_verified_evidence boolean := false;
    claim_id_text text;
    claim_id_val bigint;
    expected_owner_principal text;
BEGIN
    SELECT
        p.company_id,
        p.request_id,
        p.plan_id,
        p.revision,
        p.plan_hash,
        p.requester_principal_id,
        p.requester_employee_id
    INTO plan_row
    FROM public.plans AS p
    WHERE p.id = NEW.plan_row_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'step_outputs references missing plan row %', NEW.plan_row_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF plan_row.company_id IS DISTINCT FROM NEW.company_id
       OR plan_row.request_id IS DISTINCT FROM NEW.request_id
       OR plan_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR plan_row.revision IS DISTINCT FROM NEW.revision
       OR plan_row.plan_hash IS DISTINCT FROM NEW.plan_hash
       OR plan_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id THEN
        RAISE EXCEPTION
            'step_outputs plan provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        s.plan_row_id,
        s.company_id,
        s.request_id,
        s.plan_id,
        s.revision,
        s.step_id,
        s.service_id,
        s.capability_id,
        s.service_key,
        s.tool_contract_id,
        s.tool_contract_version,
        s.tool_contract_hash,
        s.call_role,
        s.allowed_output_fields
    INTO step_row
    FROM public.plan_steps AS s
    WHERE s.id = NEW.step_row_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'step_outputs references missing plan_step row %', NEW.step_row_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF step_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
       OR step_row.company_id IS DISTINCT FROM NEW.company_id
       OR step_row.request_id IS DISTINCT FROM NEW.request_id
       OR step_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR step_row.revision IS DISTINCT FROM NEW.revision
       OR step_row.step_id IS DISTINCT FROM NEW.step_id
       OR step_row.tool_contract_hash IS DISTINCT FROM NEW.tool_contract_hash THEN
        RAISE EXCEPTION
            'step_outputs step provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF step_row.call_role NOT IN ('primary_write', 'verify_readback', 'compensation')
       OR step_row.allowed_output_fields IS DISTINCT FROM '["claim_id"]'::jsonb THEN
        RAISE EXCEPTION
            'step_outputs step call_role or allowed_output_fields is not authorized'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        ds.id,
        ds.service_key,
        ds.driver_kind,
        ds.lifecycle_status,
        ds.internal_adapter_id,
        ds.internal_adapter_version
    INTO service_row
    FROM public.dispatch_services AS ds
    WHERE ds.id = step_row.service_id;

    IF NOT FOUND
       OR service_row.service_key IS DISTINCT FROM step_row.service_key
       OR service_row.lifecycle_status IS DISTINCT FROM 'PUBLISHED'
       OR service_row.driver_kind IS DISTINCT FROM 'internal_in_process'
       OR service_row.internal_adapter_id IS DISTINCT FROM 'internal.reimbursement'
       OR service_row.internal_adapter_version IS DISTINCT FROM '1.0.0'
       OR NOT EXISTS (
           SELECT 1
           FROM public.dispatch_service_companies AS dsc
           WHERE dsc.service_id = service_row.id
             AND dsc.company_id = NEW.company_id
       ) THEN
        RAISE EXCEPTION
            'step_outputs source service is not authorized or not published for company'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        dc.id,
        dc.service_id,
        dc.tool_contract_id,
        dc.tool_contract_version,
        dc.tool_contract_hash,
        dc.internal_operation,
        dc.lifecycle_status
    INTO cap_row
    FROM public.dispatch_capabilities AS dc
    WHERE dc.id = step_row.capability_id;

    IF NOT FOUND
       OR cap_row.service_id IS DISTINCT FROM service_row.id
       OR cap_row.lifecycle_status IS DISTINCT FROM 'PUBLISHED'
       OR cap_row.tool_contract_id IS DISTINCT FROM step_row.tool_contract_id
       OR cap_row.tool_contract_version IS DISTINCT FROM step_row.tool_contract_version
       OR cap_row.tool_contract_hash IS DISTINCT FROM step_row.tool_contract_hash
       OR cap_row.tool_contract_id IS DISTINCT FROM 'reimbursement.claim.create_and_submit'
       OR cap_row.tool_contract_version IS DISTINCT FROM '1.0.0'
       OR cap_row.internal_operation IS DISTINCT FROM 'claim.create_and_submit'
       OR NOT EXISTS (
           SELECT 1
           FROM public.dispatch_capability_companies AS dcc
           WHERE dcc.capability_id = cap_row.id
             AND dcc.company_id = NEW.company_id
       ) THEN
        RAISE EXCEPTION
            'step_outputs source capability is not authorized or not published for company'
            USING ERRCODE = 'restrict_violation';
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
       OR binding_row.call_role IS DISTINCT FROM step_row.call_role
       OR binding_row.binding_status IS DISTINCT FROM 'active' THEN
        RAISE EXCEPTION
            'step_outputs requires active matching plan_step_tasks binding'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        t.company_id,
        t.requester_principal_id,
        t.requester_employee_id,
        t.state,
        t.attempt,
        t.goal,
        t.result
    INTO task_row
    FROM public.tasks AS t
    WHERE t.task_id = NEW.task_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'step_outputs references missing task: %', NEW.task_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF task_row.company_id IS DISTINCT FROM NEW.company_id
       OR task_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id THEN
        RAISE EXCEPTION
            'step_outputs task provenance mismatch'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF task_row.state IS DISTINCT FROM 'succeeded' OR task_row.attempt < 1 THEN
        RAISE EXCEPTION
            'step_outputs requires succeeded task with at least one attempt (got state=%, attempt=%)',
            task_row.state, task_row.attempt
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.verifier_id IS DISTINCT FROM 'ver_hub_in_process'
       OR NEW.verifier_version IS DISTINCT FROM '1.0.0' THEN
        RAISE EXCEPTION
            'step_outputs verifier identity or version is not authorized'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF task_row.result->'is_test_double' = 'true'::jsonb
       OR task_row.result->>'evidence_provenance' = 'test_double'
       OR COALESCE(task_row.result->>'outcome_category', '') NOT IN ('VERIFIED', 'REPORTED_SUCCESS')
       OR task_row.result->'all_criteria_passed' IS DISTINCT FROM 'true'::jsonb THEN
        RAISE EXCEPTION
            'step_outputs requires non-test-double verified task outcome with all criteria passed'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF task_row.result->>'result_ref' IS DISTINCT FROM NEW.result_ref THEN
        RAISE EXCEPTION
            'step_outputs result_ref does not match task result_ref'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF task_row.result->'verification'->>'result' IS DISTINCT FROM 'passed'
       OR task_row.result->'verification'->>'verifier_id' IS DISTINCT FROM NEW.verifier_id
       OR jsonb_typeof(task_row.result->'verification'->'evidence_refs') IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION
            'step_outputs requires passing task verification matching verifier_id'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(task_row.goal->'completion_criteria') IS DISTINCT FROM 'array'
       OR NOT EXISTS (
           SELECT 1
           FROM jsonb_array_elements(task_row.goal->'completion_criteria') AS c(val)
           WHERE jsonb_typeof(c.val) = 'object'
             AND c.val->>'expected' = 'passed'
             AND jsonb_typeof(c.val->'verifier') = 'object'
             AND c.val->'verifier'->>'verifier_id' = NEW.verifier_id
             AND c.val->'verifier'->>'version' = NEW.verifier_version
             AND c.val->>'evidence_ref' = 'evidence:hub:in_process:verified'
       ) THEN
        RAISE EXCEPTION
            'step_outputs completion criterion does not match authorized verifier version and evidence'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        l.company_id,
        l.request_id,
        l.plan_row_id,
        l.plan_id,
        l.revision,
        l.step_row_id,
        l.step_id,
        l.task_id,
        l.call_role,
        l.attempt
    INTO ledger_row
    FROM public.plan_budget_ledger AS l
    WHERE l.call_id = NEW.call_id;

    IF NOT FOUND
       OR ledger_row.company_id IS DISTINCT FROM NEW.company_id
       OR ledger_row.request_id IS DISTINCT FROM NEW.request_id
       OR ledger_row.plan_row_id IS DISTINCT FROM NEW.plan_row_id
       OR ledger_row.plan_id IS DISTINCT FROM NEW.plan_id
       OR ledger_row.revision IS DISTINCT FROM NEW.revision
       OR ledger_row.step_row_id IS DISTINCT FROM NEW.step_row_id
       OR ledger_row.step_id IS DISTINCT FROM NEW.step_id
       OR ledger_row.task_id IS DISTINCT FROM NEW.task_id
       OR ledger_row.call_role IS DISTINCT FROM step_row.call_role
       OR ledger_row.attempt IS DISTINCT FROM task_row.attempt THEN
        RAISE EXCEPTION
            'step_outputs requires matching billed call in plan_budget_ledger'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        a.attempt_number,
        a.state,
        a.ended_at,
        a.stop_confirmed,
        a.call_id,
        a.result_ref
    INTO attempt_row
    FROM public.task_attempts AS a
    WHERE a.task_id = NEW.task_id
      AND a.attempt_number = ledger_row.attempt;

    IF NOT FOUND
       OR attempt_row.attempt_number IS DISTINCT FROM task_row.attempt
       OR attempt_row.state IS DISTINCT FROM 'succeeded'
       OR attempt_row.ended_at IS NULL
       OR attempt_row.stop_confirmed IS NOT TRUE
       OR attempt_row.call_id IS DISTINCT FROM NEW.call_id
       OR attempt_row.result_ref IS DISTINCT FROM NEW.result_ref THEN
        RAISE EXCEPTION
            'step_outputs requires matching succeeded task_attempts call evidence'
            USING ERRCODE = 'restrict_violation';
    END IF;

    FOR ev_elem IN SELECT value FROM jsonb_array_elements(NEW.evidence_refs) LOOP
        IF jsonb_typeof(ev_elem) IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION
                'step_outputs evidence_refs entries must be strings'
                USING ERRCODE = 'restrict_violation';
        END IF;
        ev_text := ev_elem #>> '{}';
        IF ev_text !~ '^evidence:[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
           OR lower(ev_text) LIKE 'evidence:test_double:%' THEN
            RAISE EXCEPTION
                'step_outputs evidence_refs entry has invalid or disallowed format: %',
                ev_text
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF NOT EXISTS (
            SELECT 1
            FROM jsonb_array_elements(task_row.result->'verification'->'evidence_refs') AS ve(val)
            WHERE jsonb_typeof(ve.val) = 'string'
              AND (ve.val #>> '{}') = ev_text
        ) THEN
            RAISE EXCEPTION
                'step_outputs evidence_ref is not present in task verification evidence: %',
                ev_text
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF ev_text = 'evidence:hub:in_process:verified' THEN
            has_verified_evidence := true;
        END IF;
    END LOOP;

    IF NOT has_verified_evidence THEN
        RAISE EXCEPTION
            'step_outputs requires authorized verified evidence ref'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(NEW.output_schema) IS DISTINCT FROM 'object'
       OR (SELECT count(*) FROM jsonb_object_keys(NEW.output_schema)) <> 1
       OR NOT (NEW.output_schema ? 'claim_id')
       OR jsonb_typeof(NEW.output_schema->'claim_id') IS DISTINCT FROM 'object'
       OR (SELECT count(*) FROM jsonb_object_keys(NEW.output_schema->'claim_id')) <> 2
       OR jsonb_typeof(NEW.output_schema->'claim_id'->'type') IS DISTINCT FROM 'string'
       OR (NEW.output_schema->'claim_id'->>'type') IS DISTINCT FROM 'integer'
       OR jsonb_typeof(NEW.output_schema->'claim_id'->'minimum') IS DISTINCT FROM 'number'
       OR (NEW.output_schema->'claim_id'->>'minimum') IS DISTINCT FROM '1' THEN
        RAISE EXCEPTION
            'step_outputs output_schema does not match authorized claim_id schema'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.classifications IS DISTINCT FROM '{"claim_id": "internal"}'::jsonb THEN
        RAISE EXCEPTION
            'step_outputs classifications must match authorized {"claim_id": "internal"}'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF jsonb_typeof(NEW.values_json) IS DISTINCT FROM 'object'
       OR (SELECT count(*) FROM jsonb_object_keys(NEW.values_json)) <> 1
       OR NOT (NEW.values_json ? 'claim_id')
       OR jsonb_typeof(NEW.values_json->'claim_id') IS DISTINCT FROM 'number' THEN
        RAISE EXCEPTION
            'step_outputs values_json must contain only a positive integer claim_id'
            USING ERRCODE = 'restrict_violation';
    END IF;

    claim_id_text := NEW.values_json->>'claim_id';
    IF claim_id_text !~ '^[1-9][0-9]*$' OR length(claim_id_text) > 16 THEN
        RAISE EXCEPTION
            'step_outputs claim_id must be a positive safe integer'
            USING ERRCODE = 'restrict_violation';
    END IF;
    claim_id_val := claim_id_text::bigint;
    IF claim_id_val < 1 OR claim_id_val > 9007199254740991 THEN
        RAISE EXCEPTION
            'step_outputs claim_id exceeds safe integer bounds'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF NEW.result_ref IS DISTINCT FROM ('result_claim_' || claim_id_text) THEN
        RAISE EXCEPTION
            'step_outputs result_ref does not match claim_id'
            USING ERRCODE = 'restrict_violation';
    END IF;

    SELECT
        c.id,
        c.employee_id,
        c.status,
        c.submitted_at,
        e.company_id AS owner_company_id,
        e.status AS owner_status
    INTO claim_row
    FROM public.expense_claims AS c
    JOIN public.employees AS e ON e.id = c.employee_id
    WHERE c.id = claim_id_val;

    IF NOT FOUND
       OR claim_row.status IS DISTINCT FROM 'submitted'
       OR claim_row.submitted_at IS NULL
       OR claim_row.owner_company_id IS DISTINCT FROM NEW.company_id
       OR claim_row.owner_status IS DISTINCT FROM 'active' THEN
        RAISE EXCEPTION
            'step_outputs claim_id does not reference an active company submitted expense claim'
            USING ERRCODE = 'restrict_violation';
    END IF;

    expected_owner_principal := 'prin_' || CASE
        WHEN length(claim_row.employee_id::text) < 4
            THEN lpad(claim_row.employee_id::text, 4, '0')
        ELSE claim_row.employee_id::text
    END;
    IF (task_row.requester_employee_id IS NOT NULL
        AND claim_row.employee_id IS DISTINCT FROM task_row.requester_employee_id)
       OR (plan_row.requester_employee_id IS NOT NULL
           AND claim_row.employee_id IS DISTINCT FROM plan_row.requester_employee_id)
       OR expected_owner_principal IS DISTINCT FROM NEW.requester_principal_id THEN
        RAISE EXCEPTION
            'step_outputs expense claim owner does not match requester'
            USING ERRCODE = 'restrict_violation';
    END IF;

    RETURN NEW;
END;
$$;
"""

_STEP_OUTPUTS_IMMUTABLE_FN = r"""
CREATE OR REPLACE FUNCTION public.step_outputs_immutable_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'step_outputs rows are immutable (% denied)', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;
"""


def upgrade() -> None:
    op.create_table(
        "step_outputs",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("company_id", sa.BigInteger(), nullable=False),
        sa.Column("request_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_row_id", sa.BigInteger(), nullable=False),
        sa.Column("step_row_id", sa.BigInteger(), nullable=False),
        sa.Column("plan_id", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("step_id", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Text(), nullable=False),
        sa.Column("call_id", sa.Text(), nullable=False),
        sa.Column("requester_principal_id", sa.Text(), nullable=False),
        sa.Column("plan_hash", sa.Text(), nullable=False),
        sa.Column("tool_contract_hash", sa.Text(), nullable=False),
        sa.Column("verifier_id", sa.Text(), nullable=False),
        sa.Column("verifier_version", sa.Text(), nullable=False),
        sa.Column("result_ref", sa.Text(), nullable=False),
        sa.Column(
            "evidence_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "output_schema",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "classifications",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "values_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("output_hash", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_step_outputs"),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_company_id_companies",
        ),
        sa.ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_request_company",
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
            name="fk_step_outputs_plan_identity",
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
            name="fk_step_outputs_step_identity",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_task_id_tasks",
        ),
        sa.ForeignKeyConstraint(
            ["task_id"],
            ["plan_step_tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_task_binding",
        ),
        sa.ForeignKeyConstraint(
            ["call_id"],
            ["plan_budget_ledger.call_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_call_id_ledger",
        ),
        sa.UniqueConstraint("step_row_id", name="uq_step_outputs_step_row_id"),
        sa.UniqueConstraint("task_id", name="uq_step_outputs_task_id"),
        sa.UniqueConstraint("call_id", name="uq_step_outputs_call_id"),
        sa.UniqueConstraint(
            "plan_id",
            "revision",
            "step_id",
            name="uq_step_outputs_plan_rev_step",
        ),
        sa.CheckConstraint(
            f"plan_id ~ '{_PLAN_ID_PATTERN}'",
            name=op.f("ck_step_outputs_plan_id_format"),
        ),
        sa.CheckConstraint(
            "revision >= 1",
            name=op.f("ck_step_outputs_revision_positive"),
        ),
        sa.CheckConstraint(
            f"step_id ~ '{_STEP_ID_PATTERN}'",
            name=op.f("ck_step_outputs_step_id_format"),
        ),
        sa.CheckConstraint(
            f"task_id ~ '{_TASK_ID_PATTERN}'",
            name=op.f("ck_step_outputs_task_id_format"),
        ),
        sa.CheckConstraint(
            f"call_id ~ '{_CALL_ID_PATTERN}'",
            name=op.f("ck_step_outputs_call_id_format"),
        ),
        sa.CheckConstraint(
            f"requester_principal_id ~ '{_REQUESTER_PRINCIPAL_PATTERN}'",
            name=op.f("ck_step_outputs_requester_principal_format"),
        ),
        sa.CheckConstraint(
            f"plan_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_step_outputs_plan_hash_format"),
        ),
        sa.CheckConstraint(
            f"tool_contract_hash ~ '{_SHA256_HEX}'",
            name=op.f("ck_step_outputs_tool_contract_hash_format"),
        ),
        sa.CheckConstraint(
            f"verifier_id ~ '{_VERIFIER_ID_PATTERN}'",
            name=op.f("ck_step_outputs_verifier_id_format"),
        ),
        sa.CheckConstraint(
            f"verifier_version ~ '{_SEMVER_PATTERN}'",
            name=op.f("ck_step_outputs_verifier_version_format"),
        ),
        sa.CheckConstraint(
            f"result_ref ~ '{_RESULT_REF_PATTERN}'",
            name=op.f("ck_step_outputs_result_ref_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' "
            "AND jsonb_array_length(evidence_refs) >= 1 "
            "AND jsonb_array_length(evidence_refs) <= 100",
            name=op.f("ck_step_outputs_evidence_refs_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(output_schema) = 'object' "
            "AND output_schema <> '{}'::jsonb",
            name=op.f("ck_step_outputs_output_schema_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(classifications) = 'object'",
            name=op.f("ck_step_outputs_classifications_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(values_json) = 'object'",
            name=op.f("ck_step_outputs_values_json_object"),
        ),
        sa.CheckConstraint(
            f"output_hash ~ '{_SHA256_PREFIXED}'",
            name=op.f("ck_step_outputs_output_hash_format"),
        ),
    )
    op.create_index("ix_step_outputs_company_id", "step_outputs", ["company_id"])
    op.create_index(
        "ix_step_outputs_company_request",
        "step_outputs",
        ["company_id", "request_id"],
    )
    op.create_index("ix_step_outputs_plan_row_id", "step_outputs", ["plan_row_id"])

    op.execute(_STEP_OUTPUTS_INSERT_GUARD_FN)
    op.execute(_STEP_OUTPUTS_IMMUTABLE_FN)
    op.execute(
        "CREATE TRIGGER trg_step_outputs_insert_guard "
        "BEFORE INSERT ON public.step_outputs "
        "FOR EACH ROW EXECUTE FUNCTION public.step_outputs_insert_guard()"
    )
    op.execute(
        "CREATE TRIGGER trg_step_outputs_immutable_guard "
        "BEFORE UPDATE OR DELETE ON public.step_outputs "
        "FOR EACH ROW EXECUTE FUNCTION public.step_outputs_immutable_guard()"
    )


def downgrade() -> None:
    op.execute("LOCK TABLE public.step_outputs IN ACCESS EXCLUSIVE MODE")

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM public.step_outputs) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0027_step_outputs while step_outputs rows exist';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        count = int(
            bind.execute(sa.text("SELECT count(*) FROM public.step_outputs")).scalar_one()
        )
        if count > 0:
            raise RuntimeError(
                "cannot downgrade 0027_step_outputs while step_outputs data exists "
                f"(count={count})"
            )

    op.execute(
        "DROP TRIGGER IF EXISTS trg_step_outputs_immutable_guard ON public.step_outputs"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_step_outputs_insert_guard ON public.step_outputs"
    )
    op.execute("DROP FUNCTION IF EXISTS public.step_outputs_immutable_guard()")
    op.execute("DROP FUNCTION IF EXISTS public.step_outputs_insert_guard()")

    op.drop_index("ix_step_outputs_plan_row_id", table_name="step_outputs")
    op.drop_index("ix_step_outputs_company_request", table_name="step_outputs")
    op.drop_index("ix_step_outputs_company_id", table_name="step_outputs")
    op.drop_table("step_outputs")
