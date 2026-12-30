"""Widen the step output insert guard for the archive family (P4-4 / Issue #204).

Replaces the step_outputs_insert_guard trigger function so the immutable
step_outputs table accepts exactly one additional verified source family
next to the frozen reimbursement family from 0027:

* internal.nextcloud_archive@1.0.0 service (internal_in_process driver),
  published and company-scoped;
* nextcloud.files.create@1.4.0 capability with internal operation
  archive.files_create, published and company-scoped;
* ver_nextcloud_b2@1.0.0 verifier with a completion criterion whose
  evidence ref binds the governed B2 write call
  (evidence:nextcloud:write:<digest32>-<attempt>);
* ["file_id"] allowed output fields, string file_id values matching the
  upstream archive identity format, and a result_<digest32>-<attempt>
  result_ref whose attempt matches the succeeded task attempt and whose
  digest/attempt bind the authorized write evidence ref.
* issuance only from a primary_write step with real_upstream provenance and
  a VERIFIED outcome, anchored on a COMPLETED online_handoffs row whose
  independently verified read-back task (ver_nextcloud_b2@1.0.0, active
  verify_readback binding, succeeded read-back attempt on the handoff
  read-back call) recorded an explicit synthetic-verifier proof.  The
  trigger reloads the locked write intent and pre-write upload evidence and
  requires the actual read-back full path, object version, content digest,
  call id, file id, contract and source to match before accepting file_id.

All provenance, binding, succeeded-task, verification, billed-ledger, and
attempt-evidence checks from 0027 apply unchanged to both families.  Like
0027 this migration is frozen: zero app.* imports so it can never drift
with active application code.

downgrade restores the 0027 guard function verbatim and refuses rollback
while any non-reimbursement (file_id) step_outputs rows exist (both online
and offline modes).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0029_step_outputs_invoice"
down_revision: str | None = "0028_online_handoffs"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

_STEP_OUTPUTS_INSERT_GUARD_FN = r"""CREATE OR REPLACE FUNCTION public.step_outputs_insert_guard()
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
    has_authorized_evidence boolean := false;
    claim_id_text text;
    claim_id_val bigint;
    expected_owner_principal text;
    output_family text;
    result_digest text;
    result_attempt text;
    file_id_text text;
    handoff_row record;
    readback_step_row record;
    readback_task_row record;
    readback_attempt_row record;
    locked_directory text;
    locked_invoice_file text;
    locked_file_path text;
    upload_content_sha256 text;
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
        s.allowed_output_fields,
        s.argument_template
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

    IF step_row.allowed_output_fields = '["claim_id"]'::jsonb THEN
        output_family := 'reimbursement_claim';
    ELSIF step_row.allowed_output_fields = '["file_id"]'::jsonb THEN
        output_family := 'nextcloud_archive_file';
    END IF;

    IF step_row.call_role NOT IN ('primary_write', 'verify_readback', 'compensation')
       OR output_family IS NULL THEN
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
       OR NOT EXISTS (
           SELECT 1
           FROM public.dispatch_service_companies AS dsc
           WHERE dsc.service_id = service_row.id
             AND dsc.company_id = NEW.company_id
       )
       OR (
           output_family = 'reimbursement_claim'
           AND (
               service_row.internal_adapter_id IS DISTINCT FROM 'internal.reimbursement'
               OR service_row.internal_adapter_version IS DISTINCT FROM '1.0.0'
           )
       )
       OR (
           output_family = 'nextcloud_archive_file'
           AND (
               service_row.internal_adapter_id IS DISTINCT FROM 'internal.nextcloud_archive'
               OR service_row.internal_adapter_version IS DISTINCT FROM '1.0.0'
           )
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
       OR NOT EXISTS (
           SELECT 1
           FROM public.dispatch_capability_companies AS dcc
           WHERE dcc.capability_id = cap_row.id
             AND dcc.company_id = NEW.company_id
       )
       OR (
           output_family = 'reimbursement_claim'
           AND (
               cap_row.tool_contract_id IS DISTINCT FROM 'reimbursement.claim.create_and_submit'
               OR cap_row.tool_contract_version IS DISTINCT FROM '1.0.0'
               OR cap_row.internal_operation IS DISTINCT FROM 'claim.create_and_submit'
           )
       )
       OR (
           output_family = 'nextcloud_archive_file'
           AND (
               cap_row.tool_contract_id IS DISTINCT FROM 'nextcloud.files.create'
               OR cap_row.tool_contract_version IS DISTINCT FROM '1.4.0'
               OR cap_row.internal_operation IS DISTINCT FROM 'archive.files_create'
           )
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

    IF output_family = 'reimbursement_claim' THEN
        IF NEW.verifier_id IS DISTINCT FROM 'ver_hub_in_process'
           OR NEW.verifier_version IS DISTINCT FROM '1.0.0' THEN
            RAISE EXCEPTION
                'step_outputs verifier identity or version is not authorized'
                USING ERRCODE = 'restrict_violation';
        END IF;
    ELSE
        IF NEW.verifier_id IS DISTINCT FROM 'ver_nextcloud_b2'
           OR NEW.verifier_version IS DISTINCT FROM '1.0.0' THEN
            RAISE EXCEPTION
                'step_outputs verifier identity or version is not authorized'
                USING ERRCODE = 'restrict_violation';
        END IF;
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

    IF output_family = 'nextcloud_archive_file' THEN
        IF NEW.result_ref !~ '^result_[0-9a-f]{32}-[1-9][0-9]*$' THEN
            RAISE EXCEPTION
                'step_outputs result_ref does not match the archive write binding'
                USING ERRCODE = 'restrict_violation';
        END IF;
        result_digest := substring(NEW.result_ref from '^result_([0-9a-f]{32})-');
        result_attempt := substring(NEW.result_ref from '-([1-9][0-9]*)$');
        IF result_attempt IS DISTINCT FROM task_row.attempt::text THEN
            RAISE EXCEPTION
                'step_outputs result_ref attempt does not match the succeeded attempt'
                USING ERRCODE = 'restrict_violation';
        END IF;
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
             AND (
                 (
                     output_family = 'reimbursement_claim'
                     AND c.val->>'evidence_ref' = 'evidence:hub:in_process:verified'
                 )
                 OR (
                     output_family = 'nextcloud_archive_file'
                     AND c.val->>'evidence_ref' =
                         'evidence:nextcloud:write:' || result_digest || '-' || result_attempt
                 )
             )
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
        IF output_family = 'reimbursement_claim'
           AND ev_text = 'evidence:hub:in_process:verified' THEN
            has_authorized_evidence := true;
        END IF;
        IF output_family = 'nextcloud_archive_file'
           AND ev_text = 'evidence:nextcloud:write:' || result_digest || '-' || result_attempt THEN
            has_authorized_evidence := true;
        END IF;
    END LOOP;

    IF NOT has_authorized_evidence THEN
        RAISE EXCEPTION
            'step_outputs requires authorized verified evidence ref'
            USING ERRCODE = 'restrict_violation';
    END IF;

    IF output_family = 'reimbursement_claim' THEN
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
    ELSE
        IF step_row.call_role IS DISTINCT FROM 'primary_write' THEN
            RAISE EXCEPTION
                'step_outputs archive source requires a primary_write step'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF task_row.result->'is_test_double' IS DISTINCT FROM 'false'::jsonb
           OR task_row.result->>'evidence_provenance' IS DISTINCT FROM 'real_upstream'
           OR task_row.result->>'outcome_category' IS DISTINCT FROM 'VERIFIED' THEN
            RAISE EXCEPTION
                'step_outputs archive requires a real-upstream verified task outcome'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF jsonb_typeof(NEW.output_schema) IS DISTINCT FROM 'object'
           OR (SELECT count(*) FROM jsonb_object_keys(NEW.output_schema)) <> 1
           OR NOT (NEW.output_schema ? 'file_id')
           OR jsonb_typeof(NEW.output_schema->'file_id') IS DISTINCT FROM 'object'
           OR (SELECT count(*) FROM jsonb_object_keys(NEW.output_schema->'file_id')) <> 1
           OR jsonb_typeof(NEW.output_schema->'file_id'->'type') IS DISTINCT FROM 'string'
           OR (NEW.output_schema->'file_id'->>'type') IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION
                'step_outputs output_schema does not match authorized file_id schema'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NEW.classifications IS DISTINCT FROM '{"file_id": "internal"}'::jsonb THEN
            RAISE EXCEPTION
                'step_outputs classifications must match authorized {"file_id": "internal"}'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF jsonb_typeof(NEW.values_json) IS DISTINCT FROM 'object'
           OR (SELECT count(*) FROM jsonb_object_keys(NEW.values_json)) <> 1
           OR NOT (NEW.values_json ? 'file_id')
           OR jsonb_typeof(NEW.values_json->'file_id') IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION
                'step_outputs values_json must contain only a string file_id'
                USING ERRCODE = 'restrict_violation';
        END IF;

        file_id_text := NEW.values_json->>'file_id';
        IF file_id_text !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$'
           OR length(file_id_text) > 128 THEN
            RAISE EXCEPTION
                'step_outputs file_id is not a verified upstream archive identity'
                USING ERRCODE = 'restrict_violation';
        END IF;

        -- Authority anchor: the issued file_id must come from the
        -- independently verified read-back fact of a completed online
        -- handoff bound to this exact write call, never from the write
        -- digest alone.
        SELECT
            h.handoff_id,
            h.readback_task_id,
            h.readback_call_id,
            h.readback_step_row_id,
            h.intent_hash,
            h.object_version
        INTO handoff_row
        FROM public.online_handoffs AS h
        WHERE h.company_id = NEW.company_id
          AND h.request_id = NEW.request_id
          AND h.plan_row_id = NEW.plan_row_id
          AND h.plan_id = NEW.plan_id
          AND h.revision = NEW.revision
          AND h.step_row_id = NEW.step_row_id
          AND h.task_id = NEW.task_id
          AND h.write_call_id = NEW.call_id
          AND h.status = 'COMPLETED'
          AND h.readback_task_id IS NOT NULL
          AND h.readback_call_id IS NOT NULL
          AND h.readback_step_row_id IS NOT NULL
        LIMIT 1;

        IF NOT FOUND THEN
            RAISE EXCEPTION
                'step_outputs archive requires a completed online handoff binding the write call and verified read-back'
                USING ERRCODE = 'restrict_violation';
        END IF;

        locked_directory := step_row.argument_template->>'path';
        locked_invoice_file := step_row.argument_template->>'invoice_file';
        IF jsonb_typeof(step_row.argument_template) IS DISTINCT FROM 'object'
           OR jsonb_typeof(step_row.argument_template->'path') IS DISTINCT FROM 'string'
           OR jsonb_typeof(step_row.argument_template->'invoice_file') IS DISTINCT FROM 'string'
           OR locked_directory IS NULL
           OR locked_directory = ''
           OR btrim(locked_directory) IS DISTINCT FROM locked_directory
           OR left(locked_directory, 1) IS DISTINCT FROM '/'
           OR (locked_directory <> '/' AND right(locked_directory, 1) = '/')
           OR locked_directory ~ '//'
           OR locked_directory ~ '/(\.|\.\.)(/|$)'
           OR locked_directory ~ '[[:cntrl:]]'
           OR position(chr(92) in locked_directory) > 0
           OR locked_invoice_file IS NULL
           OR locked_invoice_file = ''
           OR btrim(locked_invoice_file) IS DISTINCT FROM locked_invoice_file
           OR locked_invoice_file IN ('.', '..')
           OR position('/' in locked_invoice_file) > 0
           OR position(chr(92) in locked_invoice_file) > 0
           OR locked_invoice_file ~ '[[:cntrl:]]'
           OR octet_length(locked_invoice_file) > 255 THEN
            RAISE EXCEPTION
                'step_outputs archive requires a canonical locked write target'
                USING ERRCODE = 'restrict_violation';
        END IF;

        locked_file_path := CASE
            WHEN locked_directory = '/' THEN '/' || locked_invoice_file
            ELSE locked_directory || '/' || locked_invoice_file
        END;

        IF jsonb_typeof(task_row.result->'archive_write_intent') IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION
                'step_outputs archive upload evidence must be an object'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF (SELECT count(*) FROM jsonb_object_keys(task_row.result->'archive_write_intent')) <> 7 THEN
            RAISE EXCEPTION
                'step_outputs archive upload evidence must contain exactly the allowed keys'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF handoff_row.intent_hash !~ '^sha256:[0-9a-f]{64}$'
           OR handoff_row.object_version !~ '^[A-Za-z0-9][A-Za-z0-9._:+~=/-]{0,255}$'
           OR task_row.result->'archive_write_intent'->>'verification_contract'
               IS DISTINCT FROM 'agentmgr.nextcloud.archive-verification.v1'
           OR task_row.result->'archive_write_intent'->>'evidence_source'
               IS DISTINCT FROM 'synthetic_versioned_verifier_v1'
           OR task_row.result->'archive_write_intent'->>'intent_hash'
               IS DISTINCT FROM handoff_row.intent_hash
           OR task_row.result->'archive_write_intent'->>'directory'
               IS DISTINCT FROM locked_directory
           OR task_row.result->'archive_write_intent'->>'file_path'
               IS DISTINCT FROM locked_file_path
           OR task_row.result->'archive_write_intent'->>'object_version'
               IS DISTINCT FROM handoff_row.object_version
           OR task_row.result->'archive_write_intent'->>'content_sha256'
               !~ '^sha256:[0-9a-f]{64}$' THEN
            RAISE EXCEPTION
                'step_outputs archive upload evidence is not bound to the locked write intent'
                USING ERRCODE = 'restrict_violation';
        END IF;

        upload_content_sha256 := task_row.result->'archive_write_intent'->>'content_sha256';

        SELECT
            rs.call_role,
            rs.service_id,
            rs.argument_template
        INTO readback_step_row
        FROM public.plan_steps AS rs
        WHERE rs.id = handoff_row.readback_step_row_id
          AND rs.company_id = NEW.company_id
          AND rs.request_id = NEW.request_id
          AND rs.plan_row_id = NEW.plan_row_id
          AND rs.plan_id = NEW.plan_id
          AND rs.revision = NEW.revision;

        IF NOT FOUND
           OR readback_step_row.call_role IS DISTINCT FROM 'verify_readback'
           OR readback_step_row.service_id IS DISTINCT FROM step_row.service_id
           OR jsonb_typeof(readback_step_row.argument_template) IS DISTINCT FROM 'object'
           OR readback_step_row.argument_template->>'path' IS DISTINCT FROM locked_directory THEN
            RAISE EXCEPTION
                'step_outputs archive read-back step does not bind the locked write target'
                USING ERRCODE = 'restrict_violation';
        END IF;

        SELECT
            t.company_id,
            t.requester_principal_id,
            t.state,
            t.attempt,
            t.result
        INTO readback_task_row
        FROM public.tasks AS t
        WHERE t.task_id = handoff_row.readback_task_id;

        IF NOT FOUND THEN
            RAISE EXCEPTION
                'step_outputs archive references missing read-back task: %',
                handoff_row.readback_task_id
                USING ERRCODE = 'foreign_key_violation';
        END IF;

        IF readback_task_row.company_id IS DISTINCT FROM NEW.company_id
           OR readback_task_row.requester_principal_id IS DISTINCT FROM NEW.requester_principal_id
           OR readback_task_row.state IS DISTINCT FROM 'succeeded'
           OR readback_task_row.attempt IS NULL
           OR readback_task_row.attempt < 1 THEN
            RAISE EXCEPTION
                'step_outputs archive read-back task is missing or not succeeded'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF readback_task_row.result->'is_test_double' IS DISTINCT FROM 'false'::jsonb
           OR readback_task_row.result->>'outcome' IS DISTINCT FROM 'passed'
           OR readback_task_row.result->'all_criteria_passed' IS DISTINCT FROM 'true'::jsonb
           OR readback_task_row.result->'verification'->>'result' IS DISTINCT FROM 'passed'
           OR readback_task_row.result->'verification'->>'verifier_id' IS DISTINCT FROM 'ver_nextcloud_b2'
           OR readback_task_row.result->'verification'->>'verifier_version' IS DISTINCT FROM '1.0.0' THEN
            RAISE EXCEPTION
                'step_outputs archive read-back task lacks verified B2 read evidence'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF jsonb_typeof(readback_task_row.result->'readback_file') IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION
                'step_outputs archive read-back proof must be an object'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF (SELECT count(*) FROM jsonb_object_keys(readback_task_row.result->'readback_file')) <> 7 THEN
            RAISE EXCEPTION
                'step_outputs archive read-back proof must contain exactly the allowed keys'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF readback_task_row.result->'readback_file'->>'call_id'
               IS DISTINCT FROM handoff_row.readback_call_id
           OR readback_task_row.result->'readback_file'->>'contract'
               IS DISTINCT FROM 'agentmgr.nextcloud.archive-verification.v1'
           OR readback_task_row.result->'readback_file'->>'source'
               IS DISTINCT FROM 'synthetic_versioned_verifier_v1'
           OR readback_task_row.result->'readback_file'->>'file_id'
               IS DISTINCT FROM file_id_text
           OR readback_task_row.result->'readback_file'->>'file_path'
               IS DISTINCT FROM locked_file_path
           OR readback_task_row.result->'readback_file'->>'object_version'
               IS DISTINCT FROM handoff_row.object_version
           OR readback_task_row.result->'readback_file'->>'content_sha256'
               IS DISTINCT FROM upload_content_sha256 THEN
            RAISE EXCEPTION
                'step_outputs archive file_id is not anchored on a read-back proof matching locked upload evidence'
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NOT EXISTS (
            SELECT 1
            FROM public.plan_step_tasks AS rb
            WHERE rb.task_id = handoff_row.readback_task_id
              AND rb.step_row_id = handoff_row.readback_step_row_id
              AND rb.company_id = NEW.company_id
              AND rb.request_id = NEW.request_id
              AND rb.plan_row_id = NEW.plan_row_id
              AND rb.plan_id = NEW.plan_id
              AND rb.revision = NEW.revision
              AND rb.call_role = 'verify_readback'
              AND rb.binding_status = 'active'
        ) THEN
            RAISE EXCEPTION
                'step_outputs archive read-back task is not actively bound to the handoff read-back step'
                USING ERRCODE = 'restrict_violation';
        END IF;

        SELECT
            a.state,
            a.ended_at,
            a.stop_confirmed,
            a.call_id,
            a.result_ref
        INTO readback_attempt_row
        FROM public.task_attempts AS a
        WHERE a.task_id = handoff_row.readback_task_id
          AND a.attempt_number = readback_task_row.attempt;

        IF NOT FOUND
           OR readback_attempt_row.state IS DISTINCT FROM 'succeeded'
           OR readback_attempt_row.ended_at IS NULL
           OR readback_attempt_row.stop_confirmed IS NOT TRUE
           OR readback_attempt_row.call_id IS DISTINCT FROM handoff_row.readback_call_id
           OR readback_attempt_row.result_ref IS DISTINCT FROM (
               readback_task_row.result->>'result_ref'
           ) THEN
            RAISE EXCEPTION
                'step_outputs archive verified read-back attempt does not bind the handoff read-back call'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
"""

# Verbatim 0027 trigger function, restored by downgrade.
_STEP_OUTPUTS_INSERT_GUARD_FN_0027 = r"""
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


def upgrade() -> None:
    op.execute(_STEP_OUTPUTS_INSERT_GUARD_FN)


def downgrade() -> None:
    op.execute("LOCK TABLE public.step_outputs IN ACCESS EXCLUSIVE MODE")

    if op.get_context().as_sql:
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1
                    FROM public.step_outputs
                    WHERE values_json ? 'file_id'
                ) THEN
                    RAISE EXCEPTION
                        'cannot downgrade 0029_step_outputs_invoice '
                        'while non-reimbursement step_outputs rows exist';
                END IF;
            END $$;
            """
        )
    else:
        bind = op.get_bind()
        count = int(
            bind.execute(
                sa.text(
                    "SELECT count(*) FROM public.step_outputs "
                    "WHERE (values_json ? 'file_id')"
                )
            ).scalar_one()
        )
        if count > 0:
            raise RuntimeError(
                "cannot downgrade 0029_step_outputs_invoice while "
                f"non-reimbursement step_outputs rows exist (count={count})"
            )

    op.execute(_STEP_OUTPUTS_INSERT_GUARD_FN_0027)
