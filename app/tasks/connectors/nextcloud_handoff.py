"""Plan-bound two-phase OnlineHandoff execution for the B2 Nextcloud connector (P4-3 / #202).

Reuses the existing B2 connector primitives in :mod:`app.tasks.connectors.nextcloud`
for policy evaluation, task submission, leasing, PEP recheck, audit logging,
gate surfacing and outcome recording.  No raw ``plan_state``, upstream response
or credential is persisted or logged.

Lock ordering on every pre-network ``prepare`` transaction:

    Plan -> Steps -> PlanStepTask / OnlineHandoff -> BusinessOperation (incl. parent)
         -> AuthorizationSource -> Task -> TaskLease

Plan-bound tasks always obtain ``PlanExecutionLock`` and
``PlanBusinessOperationLock`` *before* claiming the task lease, then invoke the
private ``_start_attempt_impl`` and ``_recheck_execution_impl`` entries with
those locks so no ``Task -> Plan`` lock inversion can occur.
"""

from __future__ import annotations

import posixpath
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.governance import nextcloud_tool_map as tool_map
from app.governance.errors import GovernanceError
from app.governance.nextcloud_policy import NEXTCLOUD_POLICY_SET_ID
from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool
from app.governance.principal import GovernancePrincipal
from app.integrations.nextcloud import (
    NextcloudConfigError,
    NextcloudUpstreamError,
    ToolCallOutcome,
)
from app.plans import handoffs
from app.plans.errors import PlanError
from app.plans.execution import (
    lock_plan_business_operation_context,
    lock_plan_execution,
)
from app.plans.models import Plan, PlanStep
from app.plans.output_policy import NEXTCLOUD_ARCHIVE_WRITE_IDENTITY
from app.plans.outputs import issue_step_output
from app.tasks import worker
from app.tasks._service.execution_ops import _start_attempt_impl
from app.tasks._service.verification_ops import _recheck_execution_impl
from app.tasks.connectors import nextcloud as nc
from app.tasks.errors import TaskError
from app.tasks.models import Task
from app.tasks.service import mark_running, record_attempt_result

__all__ = [
    "ARCHIVE_VERIFICATION_CONTRACT_V1",
    "ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1",
    "ArchiveReadbackEvidence",
    "ArchiveReadbackVerifier",
    "ArchiveUploadEvidence",
    "execute_handoff_preview",
    "execute_handoff_readback",
    "execute_handoff_write",
]


#: Explicit versioned contract for independently verifiable archive read-back
#: evidence.  The upstream ``files_list`` response (v1.4.0) does not contain a
#: stable file identifier, object version, or content digest, so it can never
#: satisfy this contract by itself.  Connectors that can provide all four
#: facts opt in by implementing :class:`ArchiveReadbackVerifier` with exactly
#: this contract identifier.  An archive-output write without an opt-in
#: verifier is rejected before dispatch and before any upstream write call.
ARCHIVE_VERIFICATION_CONTRACT_V1 = "agentmgr.nextcloud.archive-verification.v1"
ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1 = "synthetic_versioned_verifier_v1"

_ARCHIVE_FILE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
#: Their result hands out bearer transfer links, so issuing is not completing.
_LINK_RESULT_TOOLS = frozenset({"files_upload", "files_checkout"})
_LINK_UNVERIFIED_CODE = "upstream_link_unverified"
_ARCHIVE_OBJECT_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+~=/-]{0,255}$")
_ARCHIVE_CONTENT_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass(frozen=True)
class ArchiveReadbackEvidence:
    """Normalized strong facts returned by an archive read-back verifier.

    Only these four allowlisted values are persisted.  ``file_path`` is the
    canonical full path of the archived object, not merely its directory.
    Raw upstream output, ``files_list`` entries, and any credential-bearing
    fields never cross this interface.
    """

    file_id: str
    file_path: str
    object_version: str
    content_sha256: str


@dataclass(frozen=True)
class ArchiveUploadEvidence:
    """Server-side upload facts bound to one locked write intent.

    This explicit synthetic interface is separate from untrusted plan
    arguments and from the read-back response.  It must be derived by the
    versioned verifier from the trusted upload source before any write call is
    dispatched, and is persisted with the write task for an independent
    comparison with the later read-back facts.
    """

    intent_hash: str
    directory: str
    file_path: str
    object_version: str
    content_sha256: str
    source: str


@dataclass(frozen=True)
class _PreparedRead:
    """Prepared read call plus whether it settles an archive StepOutput."""

    call: nc.PreparedReadCall
    archive_output: bool


_ARCHIVE_READBACK_RESULT_KEY = "archive_output"


class ArchiveReadbackVerifier(Protocol):
    """Versioned server-side interface for strong archive read-back evidence.

    ``contract`` must equal :data:`ARCHIVE_VERIFICATION_CONTRACT_V1`.
    ``bind_write`` must derive upload facts from the trusted upload source
    referenced by the governed write, never from user-supplied read-back text.
    ``verify`` must independently inspect the upstream read-back outcome; the
    connector compares its normalized result with the already-persisted
    upload facts before anything is committed.
    """

    contract: str

    def bind_write(
        self,
        *,
        intent_hash: str,
        directory: str,
        file_path: str,
        expected_object_version: str,
        write_arguments: Mapping[str, Any],
    ) -> ArchiveUploadEvidence: ...

    def verify(
        self,
        outcome: ToolCallOutcome,
        *,
        locked_upload_evidence: ArchiveUploadEvidence,
        write_arguments: Mapping[str, Any],
        write_call_id: str,
    ) -> ArchiveReadbackEvidence: ...


def _extract_preview_plan_state(outcome: ToolCallOutcome) -> tuple[bool, str | None]:
    """Return ``(requires_confirmation, plan_state)`` from a preview outcome."""
    structured = outcome.structured_content
    if not isinstance(structured, Mapping) or structured.get("requiresConfirmation") is not True:
        return False, None
    raw_plan_state = structured.get("plan_state")
    if raw_plan_state is None:
        return True, None
    if isinstance(raw_plan_state, str) and raw_plan_state.strip():
        return True, raw_plan_state
    raise nc.ConnectorRejected(
        "upstream_bad_response",
        message="preview returned an invalid plan_state",
    )


def _archive_output_step(
    session: Session, *, handoff: Any
) -> PlanStep | None:
    """Return the write step when this handoff requires strong file output."""
    write_step = session.scalar(
        select(PlanStep)
        .where(PlanStep.id == handoff.step_row_id)
        .execution_options(populate_existing=True)
    )
    if write_step is None:
        raise TaskError(
            "task_not_found",
            "online handoff write step is missing",
            context={"handoff_id": handoff.handoff_id},
        )
    declared_outputs = tuple(write_step.allowed_output_fields or ())
    if (
        declared_outputs != ("file_id",)
        or write_step.tool_contract_id
        != NEXTCLOUD_ARCHIVE_WRITE_IDENTITY.tool_contract_id
        or write_step.tool_contract_version
        != NEXTCLOUD_ARCHIVE_WRITE_IDENTITY.tool_contract_version
    ):
        return None
    return write_step


def _require_archive_verifier(
    session: Session,
    *,
    handoff: Any,
    verifier: ArchiveReadbackVerifier | None,
) -> None:
    """Fail closed before write/read-back unless the versioned interface exists."""
    if _archive_output_step(session, handoff=handoff) is None:
        return
    try:
        contract = getattr(verifier, "contract", None)
        bind_write = getattr(verifier, "bind_write", None)
        verify = getattr(verifier, "verify", None)
    except Exception:
        contract = None
        bind_write = None
        verify = None
    if (
        contract != ARCHIVE_VERIFICATION_CONTRACT_V1
        or not callable(bind_write)
        or not callable(verify)
    ):
        raise nc.ConnectorRejected(
            "archive_verification_unsupported",
            message=(
                "archive output requires the explicit versioned strong-evidence "
                "read-back verifier"
            ),
        )


def _canonical_archive_directory(value: Any) -> str:
    """Validate and normalize a governed archive directory path."""
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or not value.startswith("/")
        or value.startswith("//")
        or len(value) > 1024
        or "\\" in value
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise TaskError(
            "required_input_missing",
            "archive directory must be a canonical absolute path",
            context={"reason": "archive_directory_invalid"},
        )
    if value != "/" and value.endswith("/"):
        raise TaskError(
            "required_input_missing",
            "archive directory must not have a trailing separator",
            context={"reason": "archive_directory_invalid"},
        )
    parts = value.split("/")[1:]
    if value != "/" and any(
        not part or part in {".", ".."} or len(part.encode("utf-8")) > 255
        for part in parts
    ):
        raise TaskError(
            "required_input_missing",
            "archive directory must not contain traversal or empty segments",
            context={"reason": "archive_directory_invalid"},
        )
    normalized = posixpath.normpath(value)
    if normalized != value:
        raise TaskError(
            "required_input_missing",
            "archive directory is not normalized",
            context={"reason": "archive_directory_invalid"},
        )
    return normalized


def _canonical_archive_path(value: Any) -> str:
    """Validate and return one canonical absolute archive object path."""
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or not value.startswith("/")
        or value.startswith("//")
        or value.endswith("/")
        or len(value) > 2048
        or "\\" in value
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise TaskError(
            "evidence_missing",
            "archive file path must be a canonical absolute path",
            context={"reason": "archive_file_path_invalid"},
        )
    parts = value.split("/")[1:]
    if len(parts) < 2 or any(
        not part or part in {".", ".."} or len(part.encode("utf-8")) > 255
        for part in parts
    ):
        raise TaskError(
            "evidence_missing",
            "archive file path must contain canonical non-empty segments",
            context={"reason": "archive_file_path_invalid"},
        )
    if posixpath.normpath(value) != value:
        raise TaskError(
            "evidence_missing",
            "archive file path is not normalized",
            context={"reason": "archive_file_path_invalid"},
        )
    return value


def _archive_locked_target(
    write_template: Mapping[str, Any],
) -> tuple[str, str]:
    """Derive directory and full file path from the locked write intent."""
    directory = _canonical_archive_directory(write_template.get("path"))
    filename = write_template.get("invoice_file")
    if (
        not isinstance(filename, str)
        or not filename
        or filename != filename.strip()
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or len(filename.encode("utf-8")) > 255
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in filename)
    ):
        raise TaskError(
            "required_input_missing",
            "archive write intent must lock a safe invoice filename",
            context={"field": "invoice_file", "reason": "archive_filename_invalid"},
        )
    file_path = f"/{filename}" if directory == "/" else f"{directory}/{filename}"
    return directory, _canonical_archive_path(file_path)


def _normalize_archive_readback_evidence(
    evidence: Any,
    *,
    expected_file_path: str,
    expected_object_version: str,
    expected_content_sha256: str,
) -> ArchiveReadbackEvidence:
    """Validate normalized strong facts before any persistence or issuance."""
    if not isinstance(evidence, ArchiveReadbackEvidence):
        raise TaskError(
            "evidence_missing",
            "archive read-back verifier did not return normalized evidence",
            context={"reason": "archive_verification_evidence_invalid"},
        )
    if (
        not isinstance(evidence.file_id, str)
        or _ARCHIVE_FILE_ID_RE.fullmatch(evidence.file_id) is None
    ):
        raise TaskError(
            "evidence_missing",
            "archive read-back file identity is missing or invalid",
            context={"reason": "readback_file_id_invalid"},
        )
    file_path = _canonical_archive_path(evidence.file_path)
    if file_path != expected_file_path:
        raise TaskError(
            "evidence_missing",
            "archive read-back full path does not match the locked write intent",
            context={"reason": "archive_file_path_mismatch"},
        )
    if (
        not isinstance(evidence.object_version, str)
        or _ARCHIVE_OBJECT_VERSION_RE.fullmatch(evidence.object_version) is None
        or evidence.object_version != expected_object_version
    ):
        raise TaskError(
            "evidence_missing",
            "archive read-back object version is missing or does not match",
            context={"reason": "archive_object_version_mismatch"},
        )
    if (
        not isinstance(evidence.content_sha256, str)
        or _ARCHIVE_CONTENT_SHA256_RE.fullmatch(evidence.content_sha256) is None
    ):
        raise TaskError(
            "evidence_missing",
            "archive read-back content digest is missing or invalid",
            context={"reason": "archive_content_digest_invalid"},
        )
    if evidence.content_sha256 != expected_content_sha256:
        raise TaskError(
            "evidence_missing",
            "archive read-back content digest does not match the locked upload evidence",
            context={"reason": "archive_content_digest_mismatch"},
        )
    return ArchiveReadbackEvidence(
        file_id=evidence.file_id,
        file_path=file_path,
        object_version=evidence.object_version,
        content_sha256=evidence.content_sha256,
    )


def _normalize_archive_upload_evidence(
    evidence: Any,
    *,
    expected_intent_hash: str,
    expected_directory: str,
    expected_file_path: str,
    expected_object_version: str,
) -> ArchiveUploadEvidence:
    """Validate upload facts before they are locked with the write task."""
    if not isinstance(evidence, ArchiveUploadEvidence):
        raise TaskError(
            "evidence_missing",
            "archive write verifier did not return normalized upload evidence",
            context={"reason": "archive_upload_evidence_invalid"},
        )
    if (
        not isinstance(evidence.intent_hash, str)
        or _ARCHIVE_CONTENT_SHA256_RE.fullmatch(evidence.intent_hash) is None
        or evidence.intent_hash != expected_intent_hash
    ):
        raise TaskError(
            "evidence_missing",
            "archive upload evidence is not bound to the locked write intent",
            context={"reason": "archive_write_intent_mismatch"},
        )
    directory = _canonical_archive_directory(evidence.directory)
    if directory != expected_directory:
        raise TaskError(
            "evidence_missing",
            "archive upload evidence directory does not match the locked write intent",
            context={"reason": "archive_directory_mismatch"},
        )
    file_path = _canonical_archive_path(evidence.file_path)
    if file_path != expected_file_path:
        raise TaskError(
            "evidence_missing",
            "archive upload evidence full path does not match the locked write intent",
            context={"reason": "archive_file_path_mismatch"},
        )
    if (
        not isinstance(evidence.object_version, str)
        or _ARCHIVE_OBJECT_VERSION_RE.fullmatch(evidence.object_version) is None
        or evidence.object_version != expected_object_version
    ):
        raise TaskError(
            "evidence_missing",
            "archive upload evidence object version does not match the handoff",
            context={"reason": "archive_object_version_mismatch"},
        )
    if (
        not isinstance(evidence.content_sha256, str)
        or _ARCHIVE_CONTENT_SHA256_RE.fullmatch(evidence.content_sha256) is None
    ):
        raise TaskError(
            "evidence_missing",
            "archive upload evidence content digest is invalid",
            context={"reason": "archive_content_digest_invalid"},
        )
    if evidence.source != ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1:
        raise TaskError(
            "evidence_missing",
            "archive upload evidence has an unknown synthetic source",
            context={"reason": "archive_upload_evidence_source_invalid"},
        )
    return ArchiveUploadEvidence(
        intent_hash=evidence.intent_hash,
        directory=directory,
        file_path=file_path,
        object_version=evidence.object_version,
        content_sha256=evidence.content_sha256,
        source=evidence.source,
    )


def _capture_archive_upload_evidence(
    session: Session,
    *,
    handoff: Any,
    verifier: ArchiveReadbackVerifier | None,
) -> ArchiveUploadEvidence | None:
    """Bind trusted upload facts to the locked intent before dispatching write."""
    write_step = _archive_output_step(session, handoff=handoff)
    if write_step is None:
        return None
    _require_archive_verifier(session, handoff=handoff, verifier=verifier)
    assert verifier is not None
    write_template = write_step.argument_template
    if not isinstance(write_template, Mapping):
        raise TaskError(
            "required_input_missing",
            "archive write step has no governed argument template",
            context={"handoff_id": handoff.handoff_id},
        )
    intent_hash = handoff.intent_hash
    if (
        not isinstance(intent_hash, str)
        or _ARCHIVE_CONTENT_SHA256_RE.fullmatch(intent_hash) is None
    ):
        raise TaskError(
            "evidence_missing",
            "online handoff intent hash is invalid",
            context={"reason": "archive_write_intent_invalid"},
        )
    expected_directory, expected_file_path = _archive_locked_target(write_template)
    expected_object_version = handoff.object_version
    if (
        not isinstance(expected_object_version, str)
        or _ARCHIVE_OBJECT_VERSION_RE.fullmatch(expected_object_version) is None
    ):
        raise TaskError(
            "evidence_missing",
            "online handoff object version is invalid",
            context={"reason": "archive_object_version_invalid"},
        )
    try:
        raw = verifier.bind_write(
            intent_hash=intent_hash,
            directory=expected_directory,
            file_path=expected_file_path,
            expected_object_version=expected_object_version,
            write_arguments=dict(write_template),
        )
    except Exception as exc:
        raise TaskError(
            "evidence_missing",
            "archive upload evidence binding failed",
            context={"reason": "archive_upload_evidence_failed"},
        ) from exc
    return _normalize_archive_upload_evidence(
        raw,
        expected_intent_hash=intent_hash,
        expected_directory=expected_directory,
        expected_file_path=expected_file_path,
        expected_object_version=expected_object_version,
    )


def _persist_locked_archive_write_intent(
    session: Session,
    *,
    task: Task,
    evidence: ArchiveUploadEvidence,
) -> None:
    """Persist the pre-write upload facts inside the dispatch transaction."""
    document = {
        "verification_contract": ARCHIVE_VERIFICATION_CONTRACT_V1,
        "evidence_source": ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
        "intent_hash": evidence.intent_hash,
        "directory": evidence.directory,
        "file_path": evidence.file_path,
        "object_version": evidence.object_version,
        "content_sha256": evidence.content_sha256,
    }
    result = dict(task.result or {})
    existing = result.get("archive_write_intent")
    if existing is not None and existing != document:
        raise TaskError(
            "task_idempotency_conflict",
            "conflicting archive upload evidence is already locked for this task",
            context={"task_id": task.task_id},
        )
    result["archive_write_intent"] = document
    task.result = result
    session.flush()


def _load_locked_archive_write_intent(
    session: Session,
    *,
    handoff: Any,
    expected_directory: str,
    expected_file_path: str,
    expected_object_version: str,
) -> ArchiveUploadEvidence:
    """Reload and validate the upload evidence locked before the write call."""
    write_task = session.scalar(
        select(Task)
        .where(Task.task_id == handoff.task_id)
        .execution_options(populate_existing=True)
    )
    if write_task is None or write_task.state != "succeeded":
        raise TaskError(
            "evidence_missing",
            "archive write task with locked upload evidence is missing",
            context={"handoff_id": handoff.handoff_id},
        )
    result = write_task.result if isinstance(write_task.result, Mapping) else {}
    raw = result.get("archive_write_intent")
    expected_keys = {
        "verification_contract",
        "evidence_source",
        "intent_hash",
        "directory",
        "file_path",
        "object_version",
        "content_sha256",
    }
    if (
        not isinstance(raw, Mapping)
        or set(raw.keys()) != expected_keys
        or raw.get("verification_contract") != ARCHIVE_VERIFICATION_CONTRACT_V1
        or raw.get("evidence_source") != ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1
    ):
        raise TaskError(
            "evidence_missing",
            "archive write task has no valid locked upload evidence",
            context={"reason": "archive_write_intent_missing"},
        )
    return _normalize_archive_upload_evidence(
        ArchiveUploadEvidence(
            intent_hash=raw.get("intent_hash"),
            directory=raw.get("directory"),
            file_path=raw.get("file_path"),
            object_version=raw.get("object_version"),
            content_sha256=raw.get("content_sha256"),
            source=raw.get("evidence_source"),
        ),
        expected_intent_hash=handoff.intent_hash,
        expected_directory=expected_directory,
        expected_file_path=expected_file_path,
        expected_object_version=expected_object_version,
    )


def _archive_verification_context(
    session: Session, *, handoff: Any
) -> tuple[Plan, PlanStep, str, str, Mapping[str, Any], str] | None:
    """Load the governed archive-output context without persisting raw facts."""
    write_step = _archive_output_step(session, handoff=handoff)
    if write_step is None:
        return None

    plan = session.scalar(
        select(Plan)
        .where(Plan.id == handoff.plan_row_id)
        .execution_options(populate_existing=True)
    )
    if plan is None:
        raise TaskError(
            "task_not_found",
            "online handoff plan is missing",
            context={"handoff_id": handoff.handoff_id},
        )
    readback_call_id = handoff.readback_call_id
    write_call_id = handoff.write_call_id
    write_task_id = handoff.task_id
    if (
        not isinstance(readback_call_id, str)
        or not readback_call_id
        or not isinstance(write_call_id, str)
        or not write_call_id
        or not isinstance(write_task_id, str)
        or not write_task_id
    ):
        raise TaskError(
            "evidence_missing",
            "online handoff is missing bound task or call identifiers",
            context={"handoff_id": handoff.handoff_id},
        )
    write_template = write_step.argument_template
    if not isinstance(write_template, Mapping):
        raise TaskError(
            "required_input_missing",
            "archive write step has no governed argument template",
            context={"handoff_id": handoff.handoff_id},
        )
    return (
        plan,
        write_step,
        write_task_id,
        write_call_id,
        write_template,
        readback_call_id,
    )


def _verify_archive_handoff_readback(
    session: Session,
    *,
    handoff: Any,
    verifier: ArchiveReadbackVerifier | None,
    readback_outcome: ToolCallOutcome,
    readback_arguments: Mapping[str, Any],
) -> (
    tuple[
        ArchiveReadbackEvidence,
        tuple[Plan, PlanStep, str, str],
    ]
    | None
):
    """Require and independently verify strong evidence for archive output."""
    context = _archive_verification_context(session, handoff=handoff)
    if context is None:
        return None
    _require_archive_verifier(session, handoff=handoff, verifier=verifier)
    assert verifier is not None
    plan, step, write_task_id, write_call_id, write_template, _readback_call = context

    write_directory, write_file_path = _archive_locked_target(write_template)
    readback_directory = _canonical_archive_directory(
        readback_arguments.get("path")
    )
    if readback_directory != write_directory:
        raise TaskError(
            "evidence_missing",
            "archive read-back path does not match the governed write path",
            context={"reason": "archive_directory_mismatch"},
        )
    expected_object_version = handoff.object_version
    if (
        not isinstance(expected_object_version, str)
        or _ARCHIVE_OBJECT_VERSION_RE.fullmatch(expected_object_version) is None
    ):
        raise TaskError(
            "evidence_missing",
            "online handoff object version is invalid",
            context={"reason": "archive_object_version_invalid"},
        )
    locked_upload = _load_locked_archive_write_intent(
        session,
        handoff=handoff,
        expected_directory=write_directory,
        expected_file_path=write_file_path,
        expected_object_version=expected_object_version,
    )

    try:
        raw_evidence = verifier.verify(
            readback_outcome,
            locked_upload_evidence=locked_upload,
            write_arguments=dict(write_template),
            write_call_id=write_call_id,
        )
    except Exception as exc:
        raise TaskError(
            "evidence_missing",
            "archive read-back strong evidence verification failed",
            context={"reason": "archive_verification_failed"},
        ) from exc
    evidence = _normalize_archive_readback_evidence(
        raw_evidence,
        expected_file_path=write_file_path,
        expected_object_version=expected_object_version,
        expected_content_sha256=locked_upload.content_sha256,
    )
    return evidence, (plan, step, write_task_id, write_call_id)


def _record_archive_handoff_readback(
    session: Session,
    *,
    handoff: Any,
    readback_task: Task,
    evidence: ArchiveReadbackEvidence,
    now: datetime,
) -> None:
    """Persist the verifier's normalized strong facts in the same transaction.

    The explicit versioned envelope is the synthetic verification interface
    bound by this module.  It deliberately carries no ``files_list`` entries,
    no upstream ``fileid`` field, and no raw adapter output.
    """
    readback_call_id = handoff.readback_call_id
    if not isinstance(readback_call_id, str) or not readback_call_id:
        raise TaskError(
            "evidence_missing",
            "online handoff is missing the read-back call identifier",
            context={"handoff_id": handoff.handoff_id},
        )

    handoffs.record_archive_readback_fact(
        session,
        task=readback_task,
        call_id=readback_call_id,
        outcome=handoffs.RemoteReadbackOutcome(
            is_error=False,
            structured_content={
                "archive_verification": {
                    "contract": ARCHIVE_VERIFICATION_CONTRACT_V1,
                    "source": ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
                    "file_id": evidence.file_id,
                    "file_path": evidence.file_path,
                    "object_version": evidence.object_version,
                    "content_sha256": evidence.content_sha256,
                }
            },
        ),
        path=evidence.file_path,
        now=now,
    )


def _issue_archive_handoff_output(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    write_task_id: str,
    write_call_id: str,
    now: datetime,
) -> None:
    """Project verified write facts and issue the immutable archive output."""
    write_task = session.scalar(
        select(Task)
        .where(Task.task_id == write_task_id)
        .execution_options(populate_existing=True)
    )
    if write_task is None:
        raise TaskError(
            "task_not_found",
            "completed archive handoff write task is missing",
            context={"write_task_id": write_task_id},
        )
    handoffs.record_verified_write_execution_facts(
        session,
        task=write_task,
        call_id=write_call_id,
        now=now,
    )
    issue_step_output(
        session,
        plan=plan,
        step=step,
        task=write_task,
        call_id=write_call_id,
        now=now,
    )


def _acquire_plan_locks(
    session: Session, *, task_id: str, now: datetime
) -> tuple[Any, Any]:
    plan_lock = lock_plan_execution(session, task_id=task_id, now=now)
    if plan_lock is None:
        raise TaskError(
            "task_guard_rejected",
            "plan-bound handoff task is missing its plan step binding",
            context={"task_id": task_id},
        )
    plan_op_lock = lock_plan_business_operation_context(
        session, plan_lock=plan_lock
    )
    return plan_lock, plan_op_lock


def _require_mapped_tool(
    session: Session,
    *,
    handoff: Any,
    tool_name: str,
    capability: str,
    preview: bool,
    upstream_version: str | None,
) -> None:
    """Hold relay calls to the locked dual-name map; other B2 flows are unchanged."""
    if not handoffs.is_relay_request(session, request_id=handoff.request_id):
        if tool_name in nc.HUB_RELAY_ONLY_TOOLS:
            raise nc.ConnectorRejected("policy_denied")
        return
    try:
        mapping = tool_map.mapping_for_upstream_name(
            tool_name,
            upstream_version=upstream_version or "",
            mapping_version=tool_map.mapping_version_of(tool_name),
        )
    except tool_map.NextcloudToolMapError as exc:
        raise nc.ConnectorRejected(exc.code) from None
    expected = mapping.preview_capability if preview else mapping.capability
    spec = per_tool_spec_for_tool(tool_name, preview=preview)
    accepted = {expected, None if spec is None else spec.capability}
    if tool_name in nc.HUB_RELAY_ONLY_TOOLS:
        # The shared id would open creation through an existing wildcard.
        accepted.discard(expected)
    if mapping.gate_class == "read" or capability not in accepted:
        raise nc.ConnectorRejected("tool_contract_mismatch")


def _prepare_handoff_read(
    session: Session,
    *,
    handoff_id: str,
    phase: str,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: nc.B2ConnectorConfig,
    upstream_version: str | None,
    archive_verification: ArchiveReadbackVerifier | None,
    now: datetime,
) -> _PreparedRead:
    handoff = handoffs.lock_handoff(
        session,
        actor=actor,
        handoff_id=handoff_id,
        phase=phase,
        now=now,
    )
    if phase == "preview":
        _require_mapped_tool(
            session,
            handoff=handoff,
            tool_name=tool_name,
            capability=capability,
            preview=True,
            upstream_version=upstream_version,
        )
    archive_output = (
        phase == "readback"
        and _archive_output_step(session, handoff=handoff) is not None
    )
    if phase == "readback":
        _require_archive_verifier(
            session,
            handoff=handoff,
            verifier=archive_verification,
        )
    task = nc._create_read_task(  # noqa: SLF001 - connector internal helper
        session,
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        call_id=call_id,
        config=config,
        upstream_version=upstream_version,
        now=now,
    )
    if archive_output:
        task.result = {
            **dict(task.result or {}),
            _ARCHIVE_READBACK_RESULT_KEY: True,
        }
    handoffs.attach_read(
        session,
        actor=actor,
        handoff=handoff,
        phase=phase,
        task=task,
        call_id=call_id,
        now=now,
    )
    handoffs.authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase=phase,
        task=task,
        call_id=call_id,
        tool_name=tool_name,
        arguments=arguments,
        now=now,
    )
    plan_lock, plan_op_lock = _acquire_plan_locks(
        session, task_id=task.task_id, now=now
    )
    return _PreparedRead(
        call=nc._dispatch_read_task(  # noqa: SLF001 - connector internal helper
            session,
            task=task,
            actor=actor,
            capability=capability,
            tool_name=tool_name,
            call_id=call_id,
            now=now,
            plan_lock=plan_lock,
            plan_op_lock=plan_op_lock,
        ),
        archive_output=archive_output,
    )


def _dispatch_handoff_write(
    session: Session,
    *,
    handoff: Any,
    task: Task,
    actor: GovernancePrincipal,
    plan: nc.WriteCallPlan,
    call_id: str,
    now: datetime,
) -> nc.PreparedReadCall:
    handoffs.authorize_call(
        session,
        actor=actor,
        handoff=handoff,
        phase="write",
        task=task,
        call_id=call_id,
        tool_name=plan.tool_name,
        arguments=plan.arguments,
        now=now,
    )
    plan_lock, plan_op_lock = _acquire_plan_locks(
        session, task_id=task.task_id, now=now
    )
    worker_id = "b2pep-" + uuid.uuid4().hex[:12]
    claim = worker.claim_specific_task(
        session,
        task_id=task.task_id,
        worker_id=worker_id,
        execution_mode=nc.B2_EXECUTION_MODE,
        now=now,
    )
    fencing_token = int(claim.lease.fencing_token)
    execution_ref = "exec_" + call_id[len("call_") :]
    task = _start_attempt_impl(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        execution_ref=execution_ref,
        expected_revision=task.state_revision,
        boundary=nc.B2_BOUNDARY,
        now=now,
        _plan_lock=plan_lock,
        _plan_op_lock=plan_op_lock,
    )
    task = mark_running(
        session,
        task_id=task.task_id,
        actor=actor,
        worker_id=worker_id,
        fencing_token=fencing_token,
        evidence_ref=nc._start_evidence_ref(call_id),  # noqa: SLF001
        expected_revision=task.state_revision,
        boundary=nc.B2_BOUNDARY,
        now=now,
    )
    recheck = _recheck_execution_impl(
        session,
        task_id=task.task_id,
        actor=actor,
        capability=plan.capability,
        call_id=call_id,
        payload_hash_value=plan.payload_hash,
        channel="web",
        worker_id=worker_id,
        fencing_token=fencing_token,
        expected_revision=task.state_revision,
        now=now,
        _plan_lock=plan_lock,
        _plan_op_lock=plan_op_lock,
    )
    confirmation_ref = (
        task.confirmation_ref if isinstance(task.confirmation_ref, Mapping) else {}
    )
    approval_ref = task.approval_ref if isinstance(task.approval_ref, Mapping) else {}
    return nc.PreparedReadCall(
        task_id=task.task_id,
        decision_id=str(task.decision_id),
        grant_id=str(task.grant_id),
        call_id=call_id,
        worker_id=worker_id,
        fencing_token=fencing_token,
        execution_ref=execution_ref,
        capability=plan.capability,
        tool_name=plan.tool_name,
        policy_set_id=str(task.policy_set_id or NEXTCLOUD_POLICY_SET_ID),
        policy_version=recheck.policy_version or task.policy_version,
        criterion_id=nc.B2_WRITE_CRITERION_ID,
        evidence_ref=plan.evidence_ref,
        result_ref=plan.result_ref,
        confirmation_id=(
            str(confirmation_ref["confirmation_id"])
            if confirmation_ref.get("confirmation_id")
            else None
        ),
        approval_id=(
            str(approval_ref["approval_id"]) if approval_ref.get("approval_id") else None
        ),
        state_revision=task.state_revision,
    )


def _record_link_result(
    factory: Callable[[], Session],
    prepared: nc.PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: nc.B2ConnectorConfig,
    plan: nc.WriteCallPlan,
    issued: bool,
    upstream_version: str | None,
    now: datetime | None,
) -> nc.WriteCallOutcome:
    """Record a link-tool answer without completing the task or storing content.

    An issued link leaves the task ``verifying``.  Anything else is ``unknown``:
    a rejected link may still exist upstream.  The handoff is not settled.
    """
    kind = "link_issued" if issued else "unknown"
    code = None if issued else _LINK_UNVERIFIED_CODE
    with factory() as session:
        updated = record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome="completed" if issued else "lost",
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            result_ref=prepared.result_ref if issued else None,
            evidence_refs=(
                prepared.evidence_ref
                if issued
                else nc._stop_evidence_ref(prepared.call_id),  # noqa: SLF001
            ),
            stop_confirmed=False,
            error_code=code,
            reason=code,
            expected_revision=prepared.state_revision,
            boundary=nc.B2_BOUNDARY,
            now=now,
        )
        worker.release_lease(
            session,
            task_id=prepared.task_id,
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            expected_revision=updated.state_revision,
            now=now,
        )
        nc._record_audit(  # noqa: SLF001
            session,
            actor=actor,
            action=nc.AUDIT_CALL,
            call_id=prepared.call_id,
            details=nc._audit_details(  # noqa: SLF001
                config=config,
                actor=actor,
                call_id=prepared.call_id,
                tool_name=prepared.tool_name,
                capability=prepared.capability,
                outcome_code=code or kind,
                task_id=prepared.task_id,
                decision_id=prepared.decision_id,
                grant_id=prepared.grant_id,
                policy_version=prepared.policy_version,
                confirmation_id=prepared.confirmation_id,
                approval_id=prepared.approval_id,
                consumed_grant_keys=nc._consume_keys(prepared.tool_name, plan.arguments),  # noqa: SLF001
                arguments_hash=nc._arguments_hash(plan.arguments),  # noqa: SLF001
                upstream_version=upstream_version,
            ),
        )
        session.commit()
        state = str(updated.state or "")
    return nc.WriteCallOutcome(
        kind="terminal",
        connector=nc.ConnectorOutcome(
            kind=kind,
            error_code=code,
            outcome=None,
            task_id=prepared.task_id,
            task_state=state,
            call_id=prepared.call_id,
            decision_id=prepared.decision_id,
            grant_id=prepared.grant_id,
        ),
        task_id=prepared.task_id,
        payload_hash=plan.payload_hash,
    )


def _record_handoff_plan_changed(
    factory: Callable[[], Session],
    prepared: nc.PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: nc.B2ConnectorConfig,
    plan: nc.WriteCallPlan,
    upstream_version: str | None,
    now: datetime | None,
) -> nc.WriteCallOutcome:
    """Record a stale-plan answer for a handoff write without reopening or storing ``plan_state``."""
    with factory() as session:
        updated = record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome="failed",
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            evidence_refs=(nc._stop_evidence_ref(prepared.call_id),),  # noqa: SLF001
            stop_confirmed=True,
            error_code=nc.PLAN_CHANGED_CODE,
            reason=nc.PLAN_CHANGED_CODE,
            expected_revision=prepared.state_revision,
            boundary=nc.B2_BOUNDARY,
            now=now,
        )
        worker.release_lease(
            session,
            task_id=prepared.task_id,
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            expected_revision=updated.state_revision,
            now=now,
        )
        task = session.scalar(
            select(Task).where(Task.task_id == prepared.task_id).with_for_update()
        )
        if task is not None:
            task.result = {
                **dict(task.result or {}),
                "plan_changed": True,
            }
        nc._record_audit(  # noqa: SLF001
            session,
            actor=actor,
            action=nc.AUDIT_CALL,
            call_id=prepared.call_id,
            details=nc._audit_details(  # noqa: SLF001
                config=config,
                actor=actor,
                call_id=prepared.call_id,
                tool_name=prepared.tool_name,
                capability=prepared.capability,
                outcome_code=nc.PLAN_CHANGED_CODE,
                task_id=prepared.task_id,
                decision_id=prepared.decision_id,
                grant_id=prepared.grant_id,
                policy_version=prepared.policy_version,
                confirmation_id=prepared.confirmation_id,
                approval_id=prepared.approval_id,
                consumed_grant_keys=nc._consume_keys(prepared.tool_name, plan.arguments),  # noqa: SLF001
                arguments_hash=nc._arguments_hash(plan.arguments),  # noqa: SLF001
                upstream_version=upstream_version,
            ),
        )
        session.commit()
    return nc.WriteCallOutcome(
        kind="terminal",
        connector=nc.ConnectorOutcome(
            kind="failed",
            error_code=nc.PLAN_CHANGED_CODE,
            outcome=None,
            task_id=prepared.task_id,
            task_state="failed",
            call_id=prepared.call_id,
            decision_id=prepared.decision_id,
            grant_id=prepared.grant_id,
        ),
        task_id=prepared.task_id,
        payload_hash=plan.payload_hash,
    )


async def _prepare_read_or_fail(
    factory: Callable[[], Session],
    *,
    handoff_id: str,
    phase: str,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: nc.B2ConnectorConfig,
    upstream_version: str | None,
    archive_verification: ArchiveReadbackVerifier | None,
    timestamp: datetime,
) -> _PreparedRead:
    rejection: nc.ConnectorRejected | None = None
    protocol_error: Exception | None = None
    prepared: _PreparedRead | None = None
    with factory() as session:
        try:
            prepared = _prepare_handoff_read(
                session,
                handoff_id=handoff_id,
                phase=phase,
                actor=actor,
                capability=capability,
                tool_name=tool_name,
                arguments=arguments,
                call_id=call_id,
                config=config,
                upstream_version=upstream_version,
                archive_verification=archive_verification,
                now=timestamp,
            )
            session.commit()
        except nc.ConnectorRejected as exc:
            session.rollback()
            rejection = exc
        except (TaskError, GovernanceError) as exc:
            session.rollback()
            protocol_error = exc
    if rejection is not None or protocol_error is not None:
        code = (
            rejection.code
            if rejection is not None
            else str(getattr(protocol_error, "reason_code", "task_rejected"))
        )
        await nc._record_denial(  # noqa: SLF001
            factory,
            actor=actor,
            config=config,
            call_id=call_id,
            tool_name=tool_name,
            capability=capability,
            arguments=arguments,
            reason=code,
            upstream_version=upstream_version,
        )
        if rejection is not None:
            raise rejection
        assert protocol_error is not None
        raise protocol_error
    assert prepared is not None
    return prepared


async def _forward_read_call(
    factory: Callable[[], Session],
    prepared: nc.PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: nc.B2ConnectorConfig,
    arguments: Mapping[str, Any],
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None,
    now: datetime | None,
) -> ToolCallOutcome | nc.ConnectorOutcome:
    try:
        return await forward()
    except NextcloudUpstreamError as exc:
        return nc._record_upstream_error(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code=exc.code,
            upstream_status=exc.status,
            www_authenticate=exc.www_authenticate,
            timed_out=exc.code == "upstream_timeout",
            upstream_version=upstream_version,
            now=now,
        )
    except NextcloudConfigError:
        return nc._record_upstream_error(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            error_code="upstream_config_invalid",
            upstream_status=None,
            www_authenticate=None,
            timed_out=False,
            upstream_version=upstream_version,
            now=now,
        )


def _bind_write_after_preview(
    session: Session,
    *,
    handoff: Any,
    preview_task: Task,
    actor: GovernancePrincipal,
    tool_name: str,
    write_capability: str,
    arguments: Mapping[str, Any],
    plan_state: str | None,
    config: nc.B2ConnectorConfig,
    base_url: str | None,
    now: datetime,
) -> None:
    handoffs.finish_preview(
        session,
        actor=actor,
        handoff=handoff,
        task=preview_task,
        plan_state=plan_state,
        now=now,
    )
    write_args = dict(arguments)
    write_args["confirm"] = True
    if plan_state is not None:
        write_args["plan_state"] = plan_state
    else:
        write_args.pop("plan_state", None)
    write_plan = nc.build_write_call_plan(
        capability=write_capability,
        tool_name=tool_name,
        arguments=write_args,
        config=config,
    )
    nc._lock_write_call(session, actor=actor, plan=write_plan)  # noqa: SLF001
    nc._refuse_duplicate_write(  # noqa: SLF001
        session, actor=actor, plan=write_plan, standalone=False
    )
    write_task, _effective_plan, _created = nc._open_write_task_impl(  # noqa: SLF001
        session,
        actor=actor,
        plan=write_plan,
        config=config,
        now=now,
        base_url=base_url,
        reuse_existing=False,
        seal_plan_state=True,
    )
    handoffs.bind_write(
        session,
        actor=actor,
        handoff=handoff,
        task=write_task,
        plan_state=plan_state,
        now=now,
    )
    if write_task.state == "awaiting_confirmation":
        gate = nc._gate_for_task(  # noqa: SLF001
            session,
            task=write_task,
            actor=actor,
            now=now,
            base_url=base_url,
            mint=True,
        )
        if gate is not None:
            nc._enqueue_gate_surfaced(session, task=write_task, gate=gate)  # noqa: SLF001
    elif write_task.state == "awaiting_approval":
        gate = nc._gate_for_task(  # noqa: SLF001
            session,
            task=write_task,
            actor=actor,
            now=now,
            base_url=base_url,
            mint=False,
        )
        if gate is not None:
            nc._enqueue_gate_surfaced(session, task=write_task, gate=gate)  # noqa: SLF001


async def execute_handoff_preview(
    *,
    handoff_id: str,
    actor: GovernancePrincipal,
    capability: str,
    write_capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: nc.B2ConnectorConfig,
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None = None,
    base_url: str | None = None,
    session_factory: Callable[[], Session] | None = None,
    now: datetime | None = None,
) -> nc.ConnectorOutcome:
    """Run a plan-bound B2 preview, finish preview and atomically bind the write task."""
    factory = session_factory or SessionLocal
    prep_now = now or datetime.now(UTC)
    prepared_state = await _prepare_read_or_fail(
        factory,
        handoff_id=handoff_id,
        phase="preview",
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        call_id=call_id,
        config=config,
        upstream_version=upstream_version,
        archive_verification=None,
        timestamp=prep_now,
    )
    prepared = prepared_state.call
    forwarded = await _forward_read_call(
        factory,
        prepared,
        actor=actor,
        config=config,
        arguments=arguments,
        forward=forward,
        upstream_version=upstream_version,
        now=now,
    )
    if isinstance(forwarded, nc.ConnectorOutcome):
        return forwarded
    outcome = forwarded
    if outcome.is_error:
        return nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )

    settle_now = now or datetime.now(UTC)
    bind_error: Exception | None = None
    result: nc.ConnectorOutcome | None = None
    lock_failed = False
    with factory() as session:
        try:
            handoff = handoffs.lock_handoff(
                session,
                actor=actor,
                handoff_id=handoff_id,
                phase="bind",
                now=settle_now,
            )
        except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
            session.rollback()
            bind_error = exc
            lock_failed = True
        if not lock_failed:
            result, preview_task = nc._record_tool_outcome_in_session(  # noqa: SLF001
                session,
                prepared,
                actor=actor,
                config=config,
                arguments=arguments,
                outcome=outcome,
                upstream_version=upstream_version,
                now=settle_now,
            )
            try:
                with session.begin_nested():
                    requires_confirm, plan_state = _extract_preview_plan_state(outcome)
                    if not requires_confirm:
                        raise nc.ConnectorRejected(
                            "upstream_bad_response",
                            message="preview response did not indicate requiresConfirmation",
                        )
                    _bind_write_after_preview(
                        session,
                        handoff=handoff,
                        preview_task=preview_task,
                        actor=actor,
                        tool_name=tool_name,
                        write_capability=write_capability,
                        arguments=arguments,
                        plan_state=plan_state,
                        config=config,
                        base_url=base_url,
                        now=settle_now,
                    )
            except (
                nc.ConnectorRejected,
                TaskError,
                GovernanceError,
                PlanError,
                SQLAlchemyError,
            ) as exc:
                bind_error = exc
                if isinstance(exc, DBAPIError) and exc.connection_invalidated:
                    session.rollback()
                    lock_failed = True
            if not lock_failed:
                session.commit()

    if lock_failed:
        nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )
    if bind_error is not None:
        raise bind_error
    assert result is not None
    return result


async def execute_handoff_write(
    *,
    handoff_id: str,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    config: nc.B2ConnectorConfig,
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None = None,
    base_url: str | None = None,
    archive_verification: ArchiveReadbackVerifier | None = None,
    session_factory: Callable[[], Session] | None = None,
    now: datetime | None = None,
    link_check: Callable[[ToolCallOutcome], bool] | None = None,
) -> nc.WriteCallOutcome:
    """Execute only the exact bound write task of ``handoff_id`` (never opens a new task)."""
    # Without a link check the result would be recorded as plain success.
    if tool_name in _LINK_RESULT_TOOLS and link_check is None:
        raise nc.ConnectorRejected("policy_denied")
    factory = session_factory or SessionLocal
    prep_now = now or datetime.now(UTC)
    prepared: nc.PreparedReadCall | None = None
    gate_outcome: nc.WriteCallOutcome | None = None
    rejection: nc.ConnectorRejected | None = None
    protocol_error: Exception | None = None
    current_call_id: str | None = None
    effective_plan: nc.WriteCallPlan | None = None

    with factory() as session:
        try:
            handoff = handoffs.lock_handoff(
                session,
                actor=actor,
                handoff_id=handoff_id,
                phase="write",
                now=prep_now,
            )
            _require_mapped_tool(
                session,
                handoff=handoff,
                tool_name=tool_name,
                capability=capability,
                preview=False,
                upstream_version=upstream_version,
            )
            if not handoff.task_id:
                raise nc.ConnectorRejected(
                    "task_not_found",
                    message="handoff has no bound write task",
                )
            task = session.scalar(
                select(Task)
                .where(Task.task_id == handoff.task_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if (
                task is None
                or task.company_id != actor.company_id
                or task.requester_principal_id != actor.principal_id
                or not nc._is_b2_write_task(task)  # noqa: SLF001
            ):
                raise nc.ConnectorRejected(
                    "task_unauthorized_actor",
                    message="bound write task does not belong to this handoff actor",
                )
            _require_archive_verifier(
                session,
                handoff=handoff,
                verifier=archive_verification,
            )
            stored_payload = dict(task.payload or {})
            attempt = stored_payload.get("attempt")
            if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
                raise nc.ConnectorRejected(
                    "payload_hash_mismatch",
                    message="the bound task payload is not a valid write call plan",
                )
            effective_plan = nc.build_write_call_plan(
                capability=capability,
                tool_name=tool_name,
                arguments=arguments,
                config=config,
                attempt=attempt,
            )
            if (
                effective_plan.payload_hash != task.payload_hash
                or (
                    handoff.payload_hash
                    and effective_plan.payload_hash != handoff.payload_hash
                )
                or effective_plan.tool_name != handoff.tool_name
            ):
                raise nc.ConnectorRejected(
                    "payload_hash_mismatch",
                    message="the call payload does not match the bound handoff task",
                )
            state = task.state
            if state == "awaiting_confirmation":
                gate = nc._gate_for_task(  # noqa: SLF001
                    session,
                    task=task,
                    actor=actor,
                    now=prep_now,
                    base_url=base_url,
                    mint=True,
                )
                if gate is None:
                    raise nc.ConnectorRejected(
                        "confirmation_missing",
                        message="the confirmation gate is missing",
                    )
                nc._enqueue_gate_surfaced(session, task=task, gate=gate)  # noqa: SLF001
                session.commit()
                gate_outcome = nc.WriteCallOutcome(
                    kind="gate",
                    gate=gate,
                    task_id=task.task_id,
                    payload_hash=effective_plan.payload_hash,
                )
            elif state == "awaiting_approval":
                gate = nc._gate_for_task(  # noqa: SLF001
                    session,
                    task=task,
                    actor=actor,
                    now=prep_now,
                    base_url=base_url,
                    mint=False,
                )
                if gate is None:
                    raise nc.ConnectorRejected(
                        "approval_missing",
                        message="the approval gate is missing",
                    )
                nc._enqueue_gate_surfaced(session, task=task, gate=gate)  # noqa: SLF001
                session.commit()
                gate_outcome = nc.WriteCallOutcome(
                    kind="gate",
                    gate=gate,
                    task_id=task.task_id,
                    payload_hash=effective_plan.payload_hash,
                )
            elif state == "queued":
                nc._lock_write_call(session, actor=actor, plan=effective_plan)  # noqa: SLF001
                nc._refuse_duplicate_write(  # noqa: SLF001
                    session,
                    actor=actor,
                    plan=effective_plan,
                    standalone=False,
                    own_task_id=task.task_id,
                )
                upload_evidence = _capture_archive_upload_evidence(
                    session,
                    handoff=handoff,
                    verifier=archive_verification,
                )
                if upload_evidence is not None:
                    _persist_locked_archive_write_intent(
                        session,
                        task=task,
                        evidence=upload_evidence,
                    )
                call_id = nc.new_call_id()
                current_call_id = call_id
                prepared = _dispatch_handoff_write(
                    session,
                    handoff=handoff,
                    task=task,
                    actor=actor,
                    plan=effective_plan,
                    call_id=call_id,
                    now=prep_now,
                )
                nc._enqueue_gate_decided(  # noqa: SLF001
                    session,
                    task=task,
                    prepared=prepared,
                    base_url=base_url,
                )
                session.commit()
            elif state == "denied":
                code = nc._denied_code(session, task)  # noqa: SLF001
                nc._enqueue_gate_rejected(  # noqa: SLF001
                    session,
                    task=task,
                    reason_code=code,
                    base_url=base_url,
                )
                session.commit()
                raise nc.ConnectorRejected(
                    code, message="the governed gate rejected this call"
                )
            elif state in nc._B2_IN_FLIGHT_STATES:  # noqa: SLF001
                raise nc.ConnectorRejected(
                    "task_in_flight",
                    message="an attempt of this handoff write is already executing",
                )
            elif state == "failed" and bool((task.result or {}).get("plan_changed")):
                raise nc.ConnectorRejected(
                    nc.PLAN_CHANGED_CODE,
                    message="the upstream plan changed; handoff writes cannot reopen",
                )
            else:
                raise nc.ConnectorRejected(
                    nc._state_error_code(task),  # noqa: SLF001
                    message="the bound handoff task cannot execute in its current state",
                )
        except nc.ConnectorRejected as exc:
            session.rollback()
            rejection = exc
        except (TaskError, GovernanceError) as exc:
            session.rollback()
            protocol_error = exc

    if gate_outcome is not None:
        return gate_outcome
    if rejection is not None or protocol_error is not None:
        code = (
            rejection.code
            if rejection is not None
            else str(getattr(protocol_error, "reason_code", "task_rejected"))
        )
        await nc._record_denial(  # noqa: SLF001
            factory,
            actor=actor,
            config=config,
            call_id=current_call_id or nc.new_call_id(),
            tool_name=tool_name,
            capability=capability,
            arguments=arguments,
            reason=code,
            upstream_version=upstream_version,
        )
        if rejection is not None:
            raise rejection
        assert protocol_error is not None
        raise protocol_error

    assert prepared is not None and effective_plan is not None
    forwarded = await _forward_read_call(
        factory,
        prepared,
        actor=actor,
        config=config,
        arguments=effective_plan.arguments,
        forward=forward,
        upstream_version=upstream_version,
        now=now,
    )
    if isinstance(forwarded, nc.ConnectorOutcome):
        return nc.WriteCallOutcome(
            kind="terminal",
            connector=forwarded,
            task_id=prepared.task_id,
            payload_hash=effective_plan.payload_hash,
        )
    outcome = forwarded
    if nc._is_new_plan_outcome(prepared.tool_name, outcome):  # noqa: SLF001
        return _record_handoff_plan_changed(
            factory,
            prepared,
            actor=actor,
            config=config,
            plan=effective_plan,
            upstream_version=upstream_version,
            now=now,
        )
    if link_check is not None and not outcome.is_error:
        return _record_link_result(
            factory,
            prepared,
            actor=actor,
            config=config,
            plan=effective_plan,
            issued=link_check(outcome),
            upstream_version=upstream_version,
            now=now,
        )
    # Only a proven write may settle the handoff.
    if outcome.is_error or nc._write_verdict(prepared, outcome) not in (None, "done"):  # noqa: SLF001
        return nc.WriteCallOutcome(
            kind="terminal",
            connector=nc._record_tool_outcome(  # noqa: SLF001
                factory,
                prepared,
                actor=actor,
                config=config,
                arguments=effective_plan.arguments,
                outcome=outcome,
                upstream_version=upstream_version,
                now=now,
            ),
            task_id=prepared.task_id,
            payload_hash=effective_plan.payload_hash,
        )

    settle_now = now or datetime.now(UTC)
    settle_error: Exception | None = None
    result: nc.ConnectorOutcome | None = None
    lock_failed = False
    with factory() as session:
        try:
            handoff = handoffs.lock_handoff(
                session,
                actor=actor,
                handoff_id=handoff_id,
                phase="settle",
                now=settle_now,
            )
        except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
            session.rollback()
            settle_error = exc
            lock_failed = True
        if not lock_failed:
            result, task = nc._record_tool_outcome_in_session(  # noqa: SLF001
                session,
                prepared,
                actor=actor,
                config=config,
                arguments=effective_plan.arguments,
                outcome=outcome,
                upstream_version=upstream_version,
                now=settle_now,
            )
            try:
                with session.begin_nested():
                    handoffs.settle_call(
                        session,
                        actor=actor,
                        handoff=handoff,
                        phase="write",
                        task=task,
                        call_id=prepared.call_id,
                        now=settle_now,
                    )
            except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
                settle_error = exc
                if isinstance(exc, DBAPIError) and exc.connection_invalidated:
                    session.rollback()
                    lock_failed = True
            if not lock_failed:
                session.commit()

    if lock_failed:
        nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=effective_plan.arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )
    if settle_error is not None:
        raise settle_error
    assert result is not None
    return nc.WriteCallOutcome(
        kind="terminal",
        connector=result,
        task_id=prepared.task_id,
        payload_hash=effective_plan.payload_hash,
    )


def _record_failed_handoff_readback(
    factory: Callable[[], Session],
    prepared: nc.PreparedReadCall,
    *,
    actor: GovernancePrincipal,
    config: nc.B2ConnectorConfig,
    arguments: Mapping[str, Any],
    upstream_version: str | None,
    now: datetime,
) -> None:
    """Leave a clean, retryable failed read-back task after rollback.

    Read-back has no external write side effect.  If evidence verification,
    settlement, or StepOutput issuance fails, the success transaction is rolled
    back first and this separate short transaction only records the failed
    attempt and releases the fixed-lease.  The handoff remains BOUND and a new
    independently authorized read-back task may be attached.
    """
    reason_code = "archive_readback_failed"
    with factory() as session:
        updated = record_attempt_result(
            session,
            task_id=prepared.task_id,
            actor=actor,
            outcome="failed",
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            evidence_refs=(nc._stop_evidence_ref(prepared.call_id),),  # noqa: SLF001
            stop_confirmed=True,
            error_code=reason_code,
            reason=reason_code,
            expected_revision=prepared.state_revision,
            boundary=nc.B2_BOUNDARY,
            now=now,
        )
        worker.release_lease(
            session,
            task_id=prepared.task_id,
            worker_id=prepared.worker_id,
            fencing_token=prepared.fencing_token,
            expected_revision=updated.state_revision,
            now=now,
        )
        nc._record_audit(  # noqa: SLF001
            session,
            actor=actor,
            action=nc.AUDIT_CALL,
            call_id=prepared.call_id,
            details=nc._audit_details(  # noqa: SLF001
                config=config,
                actor=actor,
                call_id=prepared.call_id,
                tool_name=prepared.tool_name,
                capability=prepared.capability,
                outcome_code=reason_code,
                task_id=prepared.task_id,
                decision_id=prepared.decision_id,
                grant_id=prepared.grant_id,
                policy_version=prepared.policy_version,
                confirmation_id=prepared.confirmation_id,
                approval_id=prepared.approval_id,
                consumed_grant_keys=nc._consume_keys(  # noqa: SLF001
                    prepared.tool_name, arguments
                ),
                arguments_hash=nc._arguments_hash(arguments),  # noqa: SLF001
                upstream_version=upstream_version,
            ),
        )
        session.commit()


async def execute_handoff_readback(
    *,
    handoff_id: str,
    actor: GovernancePrincipal,
    capability: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    call_id: str,
    config: nc.B2ConnectorConfig,
    forward: Callable[[], Awaitable[ToolCallOutcome]],
    upstream_version: str | None = None,
    archive_verification: ArchiveReadbackVerifier | None = None,
    session_factory: Callable[[], Session] | None = None,
    now: datetime | None = None,
) -> nc.ConnectorOutcome:
    """Run a plan-bound readback verification call and atomically settle evidence."""
    factory = session_factory or SessionLocal
    prep_now = now or datetime.now(UTC)
    prepared_state = await _prepare_read_or_fail(
        factory,
        handoff_id=handoff_id,
        phase="readback",
        actor=actor,
        capability=capability,
        tool_name=tool_name,
        arguments=arguments,
        call_id=call_id,
        config=config,
        upstream_version=upstream_version,
        archive_verification=archive_verification,
        timestamp=prep_now,
    )
    prepared = prepared_state.call
    archive_output = prepared_state.archive_output
    forwarded = await _forward_read_call(
        factory,
        prepared,
        actor=actor,
        config=config,
        arguments=arguments,
        forward=forward,
        upstream_version=upstream_version,
        now=now,
    )
    if isinstance(forwarded, nc.ConnectorOutcome):
        return forwarded
    outcome = forwarded
    if outcome.is_error:
        return nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )

    settle_now = now or datetime.now(UTC)
    settle_error: Exception | None = None
    result: nc.ConnectorOutcome | None = None
    lock_failed = False
    with factory() as session:
        try:
            handoff = handoffs.lock_handoff(
                session,
                actor=actor,
                handoff_id=handoff_id,
                phase="settle",
                now=settle_now,
            )
        except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
            session.rollback()
            settle_error = exc
            lock_failed = True

        if not lock_failed:
            if archive_output:
                try:
                    verified = _verify_archive_handoff_readback(
                        session,
                        handoff=handoff,
                        verifier=archive_verification,
                        readback_outcome=outcome,
                        readback_arguments=arguments,
                    )
                    with session.begin_nested():
                        result, task = nc._record_tool_outcome_in_session(  # noqa: SLF001
                            session,
                            prepared,
                            actor=actor,
                            config=config,
                            arguments=arguments,
                            outcome=outcome,
                            upstream_version=upstream_version,
                            now=settle_now,
                        )
                        assert verified is not None
                        evidence, output_ctx = verified
                        _record_archive_handoff_readback(
                            session,
                            handoff=handoff,
                            readback_task=task,
                            evidence=evidence,
                            now=settle_now,
                        )
                        handoffs.settle_call(
                            session,
                            actor=actor,
                            handoff=handoff,
                            phase="readback",
                            task=task,
                            call_id=prepared.call_id,
                            now=settle_now,
                        )
                        plan, step, write_task_id, write_call_id = output_ctx
                        _issue_archive_handoff_output(
                            session,
                            plan=plan,
                            step=step,
                            write_task_id=write_task_id,
                            write_call_id=write_call_id,
                            now=settle_now,
                        )
                    session.commit()
                except Exception as exc:
                    session.rollback()
                    settle_error = exc
            else:
                # Legacy B2 handoffs keep their pre-P4-4 settlement contract:
                # the completed read-back attempt commits and releases its
                # lease even if the late handoff settlement call fails.
                result, task = nc._record_tool_outcome_in_session(  # noqa: SLF001
                    session,
                    prepared,
                    actor=actor,
                    config=config,
                    arguments=arguments,
                    outcome=outcome,
                    upstream_version=upstream_version,
                    now=settle_now,
                )
                try:
                    with session.begin_nested():
                        handoffs.settle_call(
                            session,
                            actor=actor,
                            handoff=handoff,
                            phase="readback",
                            task=task,
                            call_id=prepared.call_id,
                            now=settle_now,
                        )
                except (TaskError, GovernanceError, PlanError, SQLAlchemyError) as exc:
                    settle_error = exc
                    if isinstance(exc, DBAPIError) and exc.connection_invalidated:
                        session.rollback()
                        lock_failed = True
                if not lock_failed:
                    session.commit()

    if lock_failed and not archive_output:
        # Legacy B2 readbacks keep their pre-P4-4 contract: a lock failure may
        # still commit the completed read task.  Archive-output readbacks must
        # never take this path because the handoff and StepOutput remain
        # uncommitted.
        nc._record_tool_outcome(  # noqa: SLF001
            factory,
            prepared,
            actor=actor,
            config=config,
            arguments=arguments,
            outcome=outcome,
            upstream_version=upstream_version,
            now=now,
        )

    if settle_error is not None:
        if archive_output:
            try:
                _record_failed_handoff_readback(
                    factory,
                    prepared,
                    actor=actor,
                    config=config,
                    arguments=arguments,
                    upstream_version=upstream_version,
                    now=settle_now,
                )
            except Exception as cleanup_error:
                # Never swallow a failed cleanup.  The next archive readback
                # attempt recovers the stale task through attach_read once the
                # old lease is no longer live, with a strictly higher fencing
                # token and a clean failed attempt.
                raise cleanup_error from settle_error
        raise settle_error
    assert result is not None
    return result
