"""P4-4 output-policy tests: Nextcloud file_id issuance and consumption.

Unit tests cover the trusted source registry, transfer edges, evidence-ref
matching, producer-field derivation, and declaration builders.  Database
integration tests drive the section 5.3 archive chain with the explicit
versioned synthetic verifier, proving that the issued file_id is bound to
the locked write intent, pre-write upload evidence, canonical full path,
object version, and actual content digest.  The finance test double can
never anchor an output edge, and consumption resolves strictly from
immutable StepOutput snapshots.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.plans.handoffs import create_handoff, validate_archive_handoff_proof
from app.plans.models import Plan, PlanStep, StepOutput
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
from app.plans.models import OnlineHandoff
from app.plans.outputs import (
    issue_step_output,
    resolve_plan_inputs,
    validate_output_edges,
)
from app.tasks.errors import TaskError
from app.tasks.connectors.nextcloud_handoff import (
    ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
    ARCHIVE_VERIFICATION_CONTRACT_V1,
)
from app.tasks.models import Task
from app.tests.plans.p4_4_invoice_support import (
    SyntheticArchiveVerifier,
    answer_invoice_clarification,
    get_invoice_request,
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
        assert set(decl["input_schema"]["required"]) == {"path", "invoice_file"}
        assert decl["output_schema"]["properties"]["file_id"] == (
            policy.fields["file_id"].schema
        )
        assert set(decl["output_schema"]["properties"]) == {"file_id"}
        assert decl["hooks"]["verification"] == {
            "strategy": "synthetic_independent_verifier",
            "contract": ARCHIVE_VERIFICATION_CONTRACT_V1,
            "source": ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
        }

    def test_write_capability_has_no_read_operations(self) -> None:
        decl = nextcloud_archive_write_capability_declaration()
        blob = repr(sorted(decl))
        assert "files_readback" not in blob
        assert "files_preview" not in blob


# ---------------------------------------------------------------------------
# Database integration: archive chain issues file_id, finance consumes it
# ---------------------------------------------------------------------------


def _prepare_archive_plan(
    session: Session,
    *,
    write_strong_verifier: bool = True,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    world = setup_invoice_world(
        session, write_strong_verifier=write_strong_verifier
    )
    ctx = submit_invoice_request(session, world)
    open_ambiguity_question(session, world, ctx)
    answer_invoice_clarification(
        session, world, ctx, chosen_file=ctx["files"][0]
    )
    session.commit()
    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"
    return world, ctx, view


def _plan_and_steps(
    session: Session,
    world: dict[str, Any],
    view: dict[str, Any],
) -> tuple[Plan, dict[str, PlanStep]]:
    plan = session.scalar(
        select(Plan).where(
            Plan.company_id == world["org"].company.id,
            Plan.plan_id == view["plan_id"],
            Plan.revision == view["revision"],
        )
    )
    assert plan is not None
    steps = {
        step.step_id: step
        for step in session.scalars(
            select(PlanStep).where(PlanStep.plan_row_id == plan.id)
        )
    }
    return plan, steps


def _run_completed_archive(
    session: Session,
    *,
    verifier: SyntheticArchiveVerifier | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    world, ctx, view = _prepare_archive_plan(session)
    archive = run_archive_online_handoff(
        session,
        world,
        view,
        {
            # Preview and write share the clarified archive target; the
            # read-back capability stays directory-scoped.
            "archive_args": {
                "path": ctx["directory"],
                "invoice_file": ctx["files"][0],
            },
            "read_args": {"path": ctx["directory"]},
        },
        archive_verifier=verifier,
    )
    session.commit()
    return world, ctx, view, archive


def test_archive_chain_issues_file_id_and_finance_consumes_snapshot(
    session: Session,
) -> None:
    world, ctx, view = _prepare_archive_plan(session)
    plan, steps = _plan_and_steps(session, world, view)
    draft_step = steps["step_draft"]
    assert steps["step_write"].argument_template["invoice_file"] == ctx["files"][0]
    assert steps["step_preview"].argument_template["invoice_file"] == ctx["files"][0]

    # Fail closed: without the succeeded archive task and its issued
    # snapshot, the finance step cannot resolve its cross-step input.
    with pytest.raises(TaskError):
        resolve_plan_inputs(session, plan=plan, step=draft_step)

    verifier = SyntheticArchiveVerifier()
    archive = run_archive_online_handoff(
        session,
        world,
        view,
        {
            "archive_args": {
                "path": ctx["directory"],
                "invoice_file": ctx["files"][0],
            },
            "read_args": {"path": ctx["directory"]},
        },
        archive_verifier=verifier,
    )
    session.commit()
    assert archive["handoff"].status == "COMPLETED"
    assert archive["handoff"].object_version == "v1"
    write_task = archive["write_task"]
    session.refresh(write_task)
    assert write_task.state == "succeeded"
    session.refresh(steps["step_write"])
    assert list(steps["step_write"].allowed_output_fields) == ["file_id"]

    expected_file_path = f"{ctx['directory']}/{ctx['files'][0]}"
    committed = verifier.committed_object
    expected_file_id = committed.file_id
    expected_digest = committed.content_sha256
    assert committed.file_path == expected_file_path
    assert committed.object_version == "v1"
    assert expected_digest.startswith("sha256:")
    assert len(expected_digest) == len("sha256:") + 64
    assert verifier.bind_calls[-1]["file_path"] == expected_file_path
    assert verifier.verify_calls[-1]["locked_upload_evidence"].file_path == expected_file_path
    assert verifier.verify_calls[-1]["write_call_id"] == archive["write_call_id"]

    locked_upload = write_task.result["archive_write_intent"]
    assert locked_upload == {
        "verification_contract": ARCHIVE_VERIFICATION_CONTRACT_V1,
        "evidence_source": ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
        "intent_hash": archive["handoff"].intent_hash,
        "directory": ctx["directory"],
        "file_path": expected_file_path,
        "object_version": "v1",
        "content_sha256": expected_digest,
    }

    # The issued snapshot carries the stable file identity from the explicit
    # synthetic verifier, bound to the pre-write upload evidence and actual
    # read-back object facts.  The write digest never surfaces as file_id.
    snapshot = archive["step_output"]
    assert snapshot is not None
    assert snapshot.values_json == {"file_id": expected_file_id}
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
    assert expected_file_id != "ncfile_" + digest
    assert any(
        ref == "evidence:nextcloud:write:" + digest + "-" + str(write_task.attempt)
        for ref in write_result["evidence_refs"]
    )
    assert all(
        expected_file_id != ref
        for ref in write_result["evidence_refs"]
        if isinstance(ref, str)
    )

    readback_result = archive["readback_task"].result
    assert readback_result["is_test_double"] is False
    assert readback_result["readback_file"] == {
        "call_id": archive["readback_call_id"],
        "contract": ARCHIVE_VERIFICATION_CONTRACT_V1,
        "source": ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
        "file_id": expected_file_id,
        "file_path": expected_file_path,
        "object_version": "v1",
        "content_sha256": expected_digest,
    }
    assert (
        validate_archive_handoff_proof(session, handoff=archive["handoff"])
        == expected_file_id
    )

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
    assert resolved["invoice_file_id"] == expected_file_id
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


def test_create_handoff_rejects_missing_strong_verifier_before_preview_or_write(
    session: Session,
) -> None:
    world, _ctx, view = _prepare_archive_plan(
        session, write_strong_verifier=False
    )
    before_handoffs = int(session.scalar(select(func.count(OnlineHandoff.id))))
    before_tasks = int(session.scalar(select(func.count(Task.id))))

    with pytest.raises(TaskError) as exc_info:
        create_handoff(
            session,
            actor=world["requester_p"],
            plan_id=view["plan_id"],
            revision=view["revision"],
            step_id="step_write",
            preview_step_id="step_preview",
            object_version="v1",
            readback_step_id="step_readback",
            now=world["now"],
        )

    assert exc_info.value.reason_code == "tool_contract_mismatch"
    assert exc_info.value.context["reason"] == "archive_verification_unsupported"
    assert int(session.scalar(select(func.count(OnlineHandoff.id)))) == before_handoffs
    assert int(session.scalar(select(func.count(Task.id)))) == before_tasks


def test_same_name_stale_version_never_issues_archive_output(session: Session) -> None:
    world, ctx, view = _prepare_archive_plan(session)
    expected_file_path = f"{ctx['directory']}/{ctx['files'][0]}"
    verifier = SyntheticArchiveVerifier(serve_stale=True)
    stale = verifier.store.seed_stale_same_name(file_path=expected_file_path)

    with pytest.raises(TaskError) as exc_info:
        run_archive_online_handoff(
            session,
            world,
            view,
            {"archive_args": {"path": ctx["directory"]}},
            archive_verifier=verifier,
        )

    assert exc_info.value.reason_code == "evidence_missing"
    assert verifier.verify_calls
    assert verifier.verify_calls[0]["receipt_id"] == stale.receipt_id
    session.expire_all()
    handoff = session.scalar(
        select(OnlineHandoff)
        .where(OnlineHandoff.company_id == world["org"].company.id)
        .order_by(OnlineHandoff.id.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    assert handoff is not None
    assert handoff.status == "BOUND"
    assert handoff.readback_task_id is not None
    failed_readback = session.scalar(
        select(Task)
        .where(Task.task_id == handoff.readback_task_id)
        .execution_options(populate_existing=True)
    )
    assert failed_readback is not None
    assert failed_readback.state == "failed"
    assert "readback_file" not in (failed_readback.result or {})
    assert session.scalar(select(StepOutput).limit(1)) is None
    assert verifier.committed_object.object_version == "v1"


@pytest.mark.parametrize(
    ("tamper", "expected_reason"),
    [
        ("readback_contract", "readback_proof_invalid"),
        ("readback_source", "readback_proof_invalid"),
        ("readback_noncanonical_path", "archive_file_path_invalid"),
        ("readback_different_directory", "archive_file_path_mismatch"),
        ("readback_wrong_version", "archive_object_version_mismatch"),
        ("readback_wrong_digest", "archive_content_digest_mismatch"),
        ("readback_extra_fileid", "readback_proof_invalid"),
        ("readback_self_proof", "readback_proof_invalid"),
        ("readback_wrong_call_id", "readback_proof_invalid"),
        ("upload_path_tampered", "archive_file_path_mismatch"),
        ("upload_digest_tampered", "archive_content_digest_mismatch"),
        ("upload_version_tampered", "archive_object_version_mismatch"),
    ],
)
def test_archive_proof_rejects_readback_or_upload_evidence_not_bound_to_lock(
    session: Session,
    tamper: str,
    expected_reason: str,
) -> None:
    world, ctx, _view, archive = _run_completed_archive(session)
    handoff = archive["handoff"]
    write_task = archive["write_task"]
    readback_task = archive["readback_task"]
    readback_file = dict(readback_task.result["readback_file"])
    upload = dict(write_task.result["archive_write_intent"])
    expected_file_path = f"{ctx['directory']}/{ctx['files'][0]}"

    if tamper == "readback_contract":
        readback_file["contract"] = "agentmgr.nextcloud.archive-verification.v0"
    elif tamper == "readback_source":
        readback_file["source"] = "untrusted-files-list"
    elif tamper == "readback_noncanonical_path":
        readback_file["file_path"] = f"{ctx['directory']}/./{ctx['files'][0]}"
    elif tamper == "readback_different_directory":
        other_directory = ctx["directory"].rsplit("/", 1)[0] + "/other"
        readback_file["file_path"] = f"{other_directory}/{ctx['files'][0]}"
    elif tamper == "readback_wrong_version":
        readback_file["object_version"] = "v2"
    elif tamper == "readback_wrong_digest":
        readback_file["content_sha256"] = "sha256:" + "b" * 64
    elif tamper == "readback_extra_fileid":
        readback_file["fileid"] = readback_file["file_id"]
    elif tamper == "readback_self_proof":
        readback_file = {
            "call_id": readback_file["call_id"],
            "file_id": readback_file["file_id"],
        }
    elif tamper == "readback_wrong_call_id":
        readback_file["call_id"] = "call_other_000000000000"
    elif tamper == "upload_path_tampered":
        upload["file_path"] = f"{ctx['directory']}/other.pdf"
    elif tamper == "upload_digest_tampered":
        upload["content_sha256"] = "sha256:" + "c" * 64
    elif tamper == "upload_version_tampered":
        upload["object_version"] = "v2"
    else:
        raise AssertionError(f"unknown tamper mode: {tamper}")

    if tamper.startswith("readback_"):
        readback_result = dict(readback_task.result)
        readback_result["readback_file"] = readback_file
        readback_task.result = readback_result
    else:
        write_result = dict(write_task.result)
        write_result["archive_write_intent"] = upload
        write_task.result = write_result
    session.flush()

    with pytest.raises(TaskError) as exc_info:
        validate_archive_handoff_proof(session, handoff=handoff)

    assert exc_info.value.reason_code == "evidence_missing"
    assert exc_info.value.context["reason"] == expected_reason
    assert handoff.object_version == "v1"
    assert handoff.company_id == world["org"].company.id
    assert expected_file_path == f"{ctx['directory']}/{ctx['files'][0]}"
