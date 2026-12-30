"""P4-4 output-policy tests: Nextcloud file_id issuance and consumption.

Unit tests cover the trusted source registry, transfer edges, evidence-ref
matching, producer-field derivation, and declaration builders.  The database
integration test drives the section 5.3 archive chain end to end and proves
that file_id is issued only from the independently read-back remote
identity (the test simulates the remote response; the digest binds the
write call only and never becomes file_id), that the finance test double
can never anchor an output edge, and that consumption resolves strictly
from immutable StepOutput snapshots.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.plans.models import Plan, PlanStep
from app.plans.output_policy import (
    FAKE_FINANCE_ADAPTER_ID,
    FAKE_FINANCE_ADAPTER_VERSION,
    NEXTCLOUD_ARCHIVE_ADAPTER_ID,
    NEXTCLOUD_ARCHIVE_ADAPTER_VERSION,
    NEXTCLOUD_ARCHIVE_WRITE_IDENTITY,
    ContractIdentity,
    derive_producer_output_fields,
    get_output_source_policy,
    get_output_transfer_rule,
    nextcloud_archive_service_declaration,
    nextcloud_archive_write_capability_declaration,
)
from app.plans.handoffs import RemoteReadbackOutcome
from app.plans.outputs import (
    issue_step_output,
    resolve_plan_inputs,
    validate_output_edges,
)
from app.tasks.errors import TaskError
from app.tests.plans.p4_4_invoice_support import (
    answer_invoice_clarification,
    open_ambiguity_question,
    run_archive_online_handoff,
    setup_invoice_world,
    submit_invoice_request,
)
from app.tests.plans.test_p4_3_execution import (  # noqa: F401
    _P41_NORMALIZED_B2_SCOPE,
    _schema,
    engine,
    session,
)


# ---------------------------------------------------------------------------
# Pure unit tests (no database)
# ---------------------------------------------------------------------------


def _finance_create_identity() -> ContractIdentity:
    return ContractIdentity(
        adapter_id=FAKE_FINANCE_ADAPTER_ID,
        adapter_version=FAKE_FINANCE_ADAPTER_VERSION,
        internal_operation="voucher_draft.create",
        tool_contract_id="finance.voucher_draft.create",
        tool_contract_version="1.0.0",
    )


def _finance_read_identity() -> ContractIdentity:
    return ContractIdentity(
        adapter_id=FAKE_FINANCE_ADAPTER_ID,
        adapter_version=FAKE_FINANCE_ADAPTER_VERSION,
        internal_operation="voucher_draft.read",
        tool_contract_id="finance.voucher_draft.read",
        tool_contract_version="1.0.0",
    )


class TestNextcloudSourceRegistry:
    def test_nextcloud_write_is_the_registered_source(self) -> None:
        policy = get_output_source_policy(NEXTCLOUD_ARCHIVE_WRITE_IDENTITY)
        assert policy is not None
        assert policy.verifier_id == "ver_nextcloud_b2"
        assert policy.verifier_version == "1.0.0"
        assert sorted(policy.fields) == ["file_id"]
        assert policy.fields["file_id"].classification == "internal"
        assert policy.allowed_call_roles == frozenset({"primary_write"})
        assert policy.allowed_provenances == frozenset({"real_upstream"})

    def test_identity_constants_are_stable(self) -> None:
        assert NEXTCLOUD_ARCHIVE_ADAPTER_ID == "internal.nextcloud_archive"
        assert NEXTCLOUD_ARCHIVE_ADAPTER_VERSION == "1.0.0"

    def test_finance_test_double_is_never_a_source(self) -> None:
        assert get_output_source_policy(_finance_create_identity()) is None
        assert get_output_source_policy(_finance_read_identity()) is None


class TestEvidenceRefMatcher:
    def test_matches_write_evidence_with_digest_and_attempt(self) -> None:
        policy = get_output_source_policy(NEXTCLOUD_ARCHIVE_WRITE_IDENTITY)
        assert policy is not None
        matcher = policy.evidence_ref_matcher
        assert matcher is not None
        assert matcher("evidence:nextcloud:write:" + ("a" * 32) + "-3") is True
        assert matcher("evidence:nextcloud:write:" + ("0f" * 16) + "-1") is True

    def test_rejects_non_write_shapes(self) -> None:
        policy = get_output_source_policy(NEXTCLOUD_ARCHIVE_WRITE_IDENTITY)
        assert policy is not None
        matcher = policy.evidence_ref_matcher
        assert matcher is not None
        assert matcher("evidence:nextcloud:start:" + ("a" * 32) + "-1") is False
        assert matcher("evidence:nextcloud:write:" + ("g" * 32) + "-1") is False
        assert matcher("evidence:nextcloud:write:" + ("a" * 31) + "-1") is False
        assert matcher("evidence:nextcloud:write:" + ("A" * 32) + "-1") is False
        assert matcher("evidence:nextcloud:write:" + ("a" * 32)) is False
        assert matcher("evidence:nextcloud:write:" + ("a" * 32) + "-x") is False
        assert matcher("") is False


class TestTransferEdges:
    def test_archive_file_id_feeds_finance_draft(self) -> None:
        rule = get_output_transfer_rule(
            source=NEXTCLOUD_ARCHIVE_WRITE_IDENTITY,
            source_field="file_id",
            target=_finance_create_identity(),
            target_field="invoice_file_id",
        )
        assert rule is not None
        assert rule.classification == "internal"
        assert rule.schema == {"type": "string"}

    def test_draft_id_transfer_is_never_authorized(self) -> None:
        assert (
            get_output_transfer_rule(
                source=_finance_create_identity(),
                source_field="draft_id",
                target=_finance_read_identity(),
                target_field="draft_id",
            )
            is None
        )

    def test_wrong_field_pairs_have_no_rule(self) -> None:
        assert (
            get_output_transfer_rule(
                source=NEXTCLOUD_ARCHIVE_WRITE_IDENTITY,
                source_field="file_id",
                target=_finance_create_identity(),
                target_field="draft_id",
            )
            is None
        )
        assert (
            get_output_transfer_rule(
                source=_finance_create_identity(),
                source_field="invoice_file_id",
                target=NEXTCLOUD_ARCHIVE_WRITE_IDENTITY,
                target_field="file_id",
            )
            is None
        )


class TestProducerFieldDerivation:
    def test_derives_sorted_fields_from_downstream_refs(self) -> None:
        templates = {
            "step_write": {"path": "/inbox"},
            "step_draft": {
                "invoice_file_id": {
                    "source_step": "step_write",
                    "output_field": "file_id",
                },
                "amount": "128.50",
            },
            "step_other": {
                "file_id": {"source_step": "step_write", "output_field": "file_id"},
                "digest": {"source_step": "step_draft", "output_field": "draft_id"},
            },
        }
        derived = derive_producer_output_fields(templates)
        assert derived == {"step_draft": ("draft_id",), "step_write": ("file_id",)}

    def test_self_references_and_unknown_sources_are_ignored(self) -> None:
        templates = {
            "step_a": {
                "file_id": {"source_step": "step_a", "output_field": "file_id"},
                "ghost": {"source_step": "step_missing", "output_field": "x"},
            }
        }
        assert derive_producer_output_fields(templates) == {}

    def test_non_mapping_templates_are_ignored(self) -> None:
        assert derive_producer_output_fields({"step_a": "not-a-mapping"}) == {}


class TestDeclarationBuilders:
    def test_service_declaration_overrides(self) -> None:
        decl = nextcloud_archive_service_declaration("nextcloud_p44_test")
        assert decl["internal_adapter_id"] == NEXTCLOUD_ARCHIVE_ADAPTER_ID
        assert decl["internal_adapter_version"] == NEXTCLOUD_ARCHIVE_ADAPTER_VERSION
        assert decl["transport_protocol"] == "internal_in_process"
        with pytest.raises(TaskError):
            nextcloud_archive_service_declaration("  ")

    def test_capability_output_schema_matches_policy_field(self) -> None:
        decl = nextcloud_archive_write_capability_declaration()
        policy = get_output_source_policy(NEXTCLOUD_ARCHIVE_WRITE_IDENTITY)
        assert policy is not None
        assert decl["internal_operation"] == "archive.files_create"
        assert decl["output_schema"]["properties"]["file_id"] == (
            policy.fields["file_id"].schema
        )

    def test_write_capability_has_no_read_operations(self) -> None:
        decl = nextcloud_archive_write_capability_declaration()
        blob = repr(sorted(decl))
        assert "files_readback" not in blob
        assert "files_preview" not in blob


# ---------------------------------------------------------------------------
# Database integration: archive chain issues file_id, finance consumes it
# ---------------------------------------------------------------------------


_REMOTE_ARCHIVE_FILE_ID = "nc-7f3a9c2e41b8d6f0"


def _remote_readback_outcome(path: str) -> RemoteReadbackOutcome:
    """Simulated remote response: the upstream assigns its own identity.

    The harness only stands in for the transport layer; the identity value is
    chosen by the simulated remote, not derived from any local digest.
    """
    return RemoteReadbackOutcome(
        is_error=False,
        structured_content={
            "entries": [
                {
                    "name": str(path).rstrip("/").rsplit("/", 1)[-1],
                    "fileid": _REMOTE_ARCHIVE_FILE_ID,
                }
            ]
        },
    )


def test_archive_chain_issues_file_id_and_finance_consumes_snapshot(
    session: Session,
) -> None:
    world = setup_invoice_world(session)
    ctx = submit_invoice_request(session, world)

    open_ambiguity_question(session, world, ctx)
    envelope = answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()
    assert envelope["scope"] == "plan"
    # The plan row is minted by the audited answer activation, so its
    # identity only appears on the provide_input envelope.
    assert envelope["plan_id"]
    assert envelope["revision_state"] == "active"
    view = envelope

    plan = session.scalar(
        select(Plan).where(
            Plan.company_id == world["org"].company.id,
            Plan.plan_id == envelope["plan_id"],
            Plan.revision == envelope["revision"],
        )
    )
    assert plan is not None
    steps = {
        step.step_id: step
        for step in session.scalars(
            select(PlanStep).where(PlanStep.plan_row_id == plan.id)
        )
    }
    draft_step = steps["step_draft"]

    # Fail closed: without the succeeded archive task and its issued
    # snapshot, the finance step cannot resolve its cross-step input.
    with pytest.raises(TaskError):
        resolve_plan_inputs(session, plan=plan, step=draft_step)

    archive = run_archive_online_handoff(
        session,
        world,
        view,
        {
            # Preview and write share the unified template that includes the
            # clarified archive target; the readback stays directory-scoped.
            "archive_args": {
                "path": ctx["directory"],
                "invoice_file": ctx["files"][0],
            },
            "read_args": {"path": ctx["directory"]},
        },
        remote_readback=_remote_readback_outcome(ctx["directory"]),
    )
    session.commit()
    assert archive["handoff"].status == "COMPLETED"
    write_task = archive["write_task"]
    session.refresh(write_task)
    assert write_task.state == "succeeded"
    session.refresh(steps["step_write"])
    assert list(steps["step_write"].allowed_output_fields) == ["file_id"]

    # The issued snapshot carries the remote identity: read back via the
    # governed read task, recorded by the connector bridge from the actual
    # remote response, and issued through the real B2 verification path.
    # The write digest binds the write call only and never surfaces as
    # file_id.
    snapshot = archive["step_output"]
    assert snapshot is not None
    assert snapshot.values_json == {"file_id": _REMOTE_ARCHIVE_FILE_ID}
    assert snapshot.task_id == write_task.task_id
    assert snapshot.verifier_id == "ver_nextcloud_b2"

    write_result = write_task.result
    assert write_result["is_test_double"] is False
    assert write_result["evidence_provenance"] == "real_upstream"
    assert write_result["outcome_category"] == "VERIFIED"
    result_match = re.fullmatch(
        r"result_([0-9a-f]{32})-([0-9]+)",
        str(write_result["result_ref"]),
    )
    assert result_match is not None, "write result_ref must bind a 32-hex digest"
    digest = result_match.group(1)
    assert _REMOTE_ARCHIVE_FILE_ID != "ncfile_" + digest
    assert any(
        ref == "evidence:nextcloud:write:" + digest + "-" + str(write_task.attempt)
        for ref in write_result["evidence_refs"]
    )
    assert all(
        _REMOTE_ARCHIVE_FILE_ID != ref
        for ref in write_result["evidence_refs"]
        if isinstance(ref, str)
    )

    readback_result = archive["readback_task"].result
    assert readback_result["is_test_double"] is False
    assert readback_result["readback_file"] == {
        "call_id": archive["readback_call_id"],
        "file_id": _REMOTE_ARCHIVE_FILE_ID,
    }

    # Idempotent re-issue returns the same immutable snapshot row.
    again = issue_step_output(
        session,
        plan=plan,
        step=steps["step_write"],
        task=write_task,
        call_id=archive["write_call_id"],
    )
    assert again is not None and again.id == snapshot.id

    # The finance draft consumes the archived file_id strictly from the
    # verified StepOutput snapshot.
    resolved, refs = resolve_plan_inputs(session, plan=plan, step=draft_step)
    assert resolved["invoice_file_id"] == _REMOTE_ARCHIVE_FILE_ID
    assert any(
        ref["input_field"] == "invoice_file_id"
        and ref["source_step"] == "step_write"
        and ref["output_field"] == "file_id"
        for ref in refs
    )

    # The finance test double can never anchor a transfer edge: the draft
    # readback must use business keys instead of a draft_id output edge.
    assert get_output_source_policy(_finance_create_identity()) is None
    assert (
        get_output_transfer_rule(
            source=_finance_create_identity(),
            source_field="draft_id",
            target=_finance_read_identity(),
            target_field="draft_id",
        )
        is None
    )

    # Every declared edge is authorized, so the full plan body validates.
    validate_output_edges(
        session,
        company_id=plan.company_id,
        steps=list(steps.values()),
    )

    # The draft readback is a business-key step: it declares no cross-step
    # output reference, because the finance test double can never anchor an
    # output edge or a StepOutput snapshot (enforced by the transfer-rule
    # unit tests above).
    draft_read_step = steps.get("step_draft_read")
    if draft_read_step is not None:
        template = draft_read_step.argument_template
        assert isinstance(template, dict)
        for value in template.values():
            if isinstance(value, dict):
                assert not ({"source_step", "output_field"} & set(value))
        assert draft_read_step.allowed_output_fields in ((), None) or tuple(
            draft_read_step.allowed_output_fields
        ) == ()
