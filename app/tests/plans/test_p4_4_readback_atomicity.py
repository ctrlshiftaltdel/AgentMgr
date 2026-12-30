"""P4-4 strong archive read-back atomicity and locked-write evidence tests.

These tests drive the real governed handoff and task paths against the
isolated PostgreSQL test database.  They intentionally simulate only the
transport-shaped upstream result and the explicit versioned verifier; no
test skips, mock assertions, or fabricated ``files_list`` identities are used.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.dispatch.registry import scoped_connector_registry
from app.governance.principal import system_recovery_principal
from app.integrations.nextcloud import ToolCallOutcome
from app.plans import handoffs
from app.plans.models import OnlineHandoff, PlanStep, StepOutput
from app.tasks import worker
from app.tasks.connectors import nextcloud as nc
from app.tasks.connectors import nextcloud_handoff
from app.tasks.connectors.nextcloud import B2ConnectorConfig
from app.tasks.connectors.nextcloud_handoff import (
    ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
    ARCHIVE_VERIFICATION_CONTRACT_V1,
    ArchiveReadbackEvidence,
    ArchiveUploadEvidence,
    execute_handoff_preview,
    execute_handoff_readback,
    execute_handoff_write,
)
from app.tasks.models import Task, TaskAttempt, TaskConfirmation, TaskEvent, TaskLease
from app.tasks.errors import TaskError
from app.tasks.service import confirm_task, record_attempt_result, request_cancel
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.plans.p4_4_invoice_support import (
    INVOICE_ARCHIVE_DIR,
    answer_invoice_clarification,
    cancel_invoice_request,
    get_invoice_request,
    open_ambiguity_question,
    setup_invoice_world,
    submit_invoice_request,
)
from app.tests.plans.test_p4_3_execution import _PLAN_STATE


OTHER_FULL_PATH = f"{INVOICE_ARCHIVE_DIR}/other-invoice.pdf"
OTHER_DIRECTORY = "/Team/Reimburse/2026-11"
UPLOAD_DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
FILE_ID = "ncid-1234567890abcdef"


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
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


@dataclass(frozen=True)
class _StoredObject:
    file_id: str
    file_path: str
    object_version: str
    content_sha256: str


@dataclass
class _SyntheticArchiveStore:
    """Independent server-side object store used by the synthetic verifier.

    The write transport records the uploaded object here.  The read transport
    returns a realistic unversioned MCP tool listing without any file-id,
    digest or version fields.  Only the versioned verifier reads this store's
    strong metadata after the read-back call.
    """

    objects: dict[str, _StoredObject] = field(default_factory=dict)

    def record_upload(
        self,
        *,
        file_id: str,
        directory: str,
        filename: str,
        object_version: str,
        content_sha256: str,
        file_path_override: str | None = None,
    ) -> None:
        file_path = file_path_override or f"{directory.rstrip('/')}/{filename}"
        self.objects[file_path] = _StoredObject(
            file_id=file_id,
            file_path=file_path,
            object_version=object_version,
            content_sha256=content_sha256,
        )

    def listed_content(self, directory: str) -> ToolCallOutcome:
        listed = [
            {
                "name": path.rsplit("/", 1)[-1],
                "path": path,
                "contentType": "application/pdf",
                "isDir": False,
                "size": 64,
                "mtime": 1798704000,
            }
            for path, obj in sorted(self.objects.items())
            if obj.file_path.rsplit("/", 1)[0] == directory.rstrip("/")
        ]
        return ToolCallOutcome(
            is_error=False,
            content=(
                {
                    "type": "text",
                    "text": json.dumps(
                        {"path": directory, "objects": listed},
                        sort_keys=True,
                    ),
                },
            ),
        )

    def mirrored(self) -> "_SyntheticArchiveStore":
        return _SyntheticArchiveStore(objects=dict(self.objects))


@dataclass
class _Verifier:
    contract: str = ARCHIVE_VERIFICATION_CONTRACT_V1
    upload_digest: str = UPLOAD_DIGEST
    upload_source: str = ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1
    upload_intent_override: str | None = None
    upload_directory_override: str | None = None
    upload_file_path_override: str | None = None
    upload_version_override: str | None = None
    file_id: str = FILE_ID
    store: _SyntheticArchiveStore = field(default_factory=_SyntheticArchiveStore)
    remote_digest: str = UPLOAD_DIGEST
    remote_version: str = "v1"
    remote_file_path: str | None = None
    bind_error: Exception | None = None
    verify_error: Exception | None = None
    bind_calls: list[dict[str, Any]] = field(default_factory=list)
    verify_calls: list[dict[str, Any]] = field(default_factory=list)

    def bind_write(
        self,
        *,
        intent_hash: str,
        directory: str,
        file_path: str,
        expected_object_version: str,
        write_arguments: dict[str, Any],
    ) -> ArchiveUploadEvidence:
        self.bind_calls.append(
            {
                "intent_hash": intent_hash,
                "directory": directory,
                "file_path": file_path,
                "expected_object_version": expected_object_version,
                "write_arguments": write_arguments,
            }
        )
        if self.bind_error is not None:
            raise self.bind_error
        return ArchiveUploadEvidence(
            intent_hash=self.upload_intent_override or intent_hash,
            directory=self.upload_directory_override or directory,
            file_path=self.upload_file_path_override or file_path,
            object_version=(
                self.upload_version_override or expected_object_version
            ),
            content_sha256=self.upload_digest,
            source=self.upload_source,
        )

    def record_write_transport(self, write_arguments: dict[str, Any]) -> None:
        self.store.record_upload(
            file_id=self.file_id,
            directory=str(write_arguments["path"]),
            filename=str(write_arguments["invoice_file"]),
            object_version=self.remote_version,
            content_sha256=self.remote_digest,
            file_path_override=self.remote_file_path,
        )

    def readback_transport(self, readback_arguments: dict[str, Any]) -> ToolCallOutcome:
        return self.store.listed_content(str(readback_arguments["path"]))

    def verify(
        self,
        outcome: ToolCallOutcome,
        *,
        locked_upload_evidence: ArchiveUploadEvidence,
        write_arguments: dict[str, Any],
        write_call_id: str,
    ) -> ArchiveReadbackEvidence:
        self.verify_calls.append(
            {
                "outcome": outcome,
                "locked_upload_evidence": locked_upload_evidence,
                "write_arguments": write_arguments,
                "write_call_id": write_call_id,
            }
        )
        if self.verify_error is not None:
            raise self.verify_error
        if outcome.is_error or outcome.structured_content is not None:
            raise ValueError("readback transport must be MCP content blocks only")
        if len(outcome.content) != 1 or outcome.content[0].get("type") != "text":
            raise ValueError("readback transport content block is invalid")
        listed = json.loads(str(outcome.content[0]["text"]))
        if not isinstance(listed, dict) or not isinstance(listed.get("objects"), list):
            raise ValueError("readback transport listing is invalid")
        observed_paths = [
            item.get("path")
            for item in listed["objects"]
            if isinstance(item, dict) and isinstance(item.get("path"), str)
        ]
        matching = [
            self.store.objects[path]
            for path in observed_paths
            if path in self.store.objects
        ]
        if len(matching) != 1:
            raise ValueError("independent store inspection did not find one object")
        actual = matching[0]
        # The verifier returns independently stored strong metadata, never a
        # digest/version/file id inferred from the unversioned listing text.
        return ArchiveReadbackEvidence(
            file_id=actual.file_id,
            file_path=actual.file_path,
            object_version=actual.object_version,
            content_sha256=actual.content_sha256,
        )


def _task(session: Session, task_id: str) -> Task:
    session.expire_all()
    task = session.scalar(
        select(Task)
        .where(Task.task_id == task_id)
        .execution_options(populate_existing=True)
    )
    assert task is not None
    return task


def _handoff(session: Session, handoff_id: str) -> OnlineHandoff:
    session.expire_all()
    row = session.scalar(
        select(OnlineHandoff)
        .where(OnlineHandoff.handoff_id == handoff_id)
        .execution_options(populate_existing=True)
    )
    assert row is not None
    return row


def _attempt_count(session: Session, task_id: str) -> int:
    return int(
        session.scalar(
            select(func.count(TaskAttempt.id)).where(TaskAttempt.task_id == task_id)
        )
    )


def _active_lease_count(session: Session, task_id: str) -> int:
    return int(
        session.scalar(
            select(func.count(TaskLease.id)).where(
                TaskLease.task_id == task_id,
                TaskLease.released_at.is_(None),
            )
        )
    )


def _step_output(session: Session, step_row_id: int) -> StepOutput | None:
    session.expire_all()
    return session.scalar(
        select(StepOutput)
        .where(StepOutput.step_row_id == step_row_id)
        .execution_options(populate_existing=True)
    )


def _prepare_bound_write(session: Session) -> dict[str, Any]:
    world = setup_invoice_world(session)
    ctx = submit_invoice_request(
        session,
        world,
        directory=INVOICE_ARCHIVE_DIR,
    )
    open_ambiguity_question(session, world, ctx)
    answer_invoice_clarification(
        session,
        world,
        ctx,
        chosen_file=ctx["files"][0],
    )
    session.commit()
    view = get_invoice_request(session, world, ctx)
    assert view["status"] == "in_progress"

    timestamp = world["now"]
    step_rows = {
        step.step_id: step
        for step in session.scalars(
            select(PlanStep).where(
                PlanStep.plan_id == view["plan_id"],
                PlanStep.revision == view["revision"],
            )
        )
    }
    preview_template = dict(step_rows["step_preview"].argument_template)
    write_business = dict(step_rows["step_write"].argument_template)
    readback_template = dict(step_rows["step_readback"].argument_template)
    assert preview_template == write_business
    assert write_business["path"] == INVOICE_ARCHIVE_DIR
    invoice_file = write_business["invoice_file"]
    assert isinstance(invoice_file, str) and invoice_file
    archive_file_path = f"{INVOICE_ARCHIVE_DIR}/{invoice_file}"
    assert readback_template == {"path": INVOICE_ARCHIVE_DIR}

    handoff = handoffs.create_handoff(
        session,
        actor=world["requester_p"],
        plan_id=view["plan_id"],
        revision=view["revision"],
        step_id="step_write",
        preview_step_id="step_preview",
        object_version="v1",
        readback_step_id="step_readback",
        now=timestamp,
    )
    handoff_id = handoff.handoff_id
    session.commit()

    factory = lambda: Session(session.get_bind())  # noqa: E731

    async def _preview_forward() -> ToolCallOutcome:
        return ToolCallOutcome(
            is_error=False,
            structured_content={
                "requiresConfirmation": True,
                "plan_state": _PLAN_STATE,
            },
        )

    # The setup helper owns the concrete capability constants; derive the
    # published capability names from the plan steps instead of hard-coding
    # a second catalog contract in this test.
    capability_by_step = {
        row.step_id: f"{row.tool_contract_id}@{row.tool_contract_version}"
        for row in step_rows.values()
        if row.step_id in {"step_preview", "step_write", "step_readback"}
    }

    async def _run_preview_real() -> Any:
        return await execute_handoff_preview(
            handoff_id=handoff_id,
            actor=world["requester_p"],
            capability=capability_by_step["step_preview"],
            write_capability=capability_by_step["step_write"],
            tool_name=step_rows["step_preview"].action_id,
            arguments=preview_template,
            call_id=nc.new_call_id(),
            config=B2ConnectorConfig(),
            forward=_preview_forward,
            upstream_version="1.4.0",
            session_factory=factory,
            now=timestamp,
        )

    with scoped_connector_registry(world["finance_registry"]):
        preview_result = asyncio.run(_run_preview_real())
    assert preview_result.kind == "completed"

    handoff = _handoff(session, handoff_id)
    write_task = _task(session, handoff.task_id)
    with scoped_connector_registry(world["finance_registry"]):
        confirmation = session.scalar(
            select(TaskConfirmation)
            .where(
                TaskConfirmation.task_id == write_task.task_id,
                TaskConfirmation.status == "pending",
            )
            .order_by(TaskConfirmation.id.desc())
        )
        assert confirmation is not None
        write_task = confirm_task(
            session,
            task_id=write_task.task_id,
            actor=world["requester_p"],
            confirmation_id=confirmation.confirmation_id,
            channel="web",
            now=timestamp,
        )
        session.commit()
    assert write_task.state == "queued"
    return {
        "world": world,
        "ctx": ctx,
        "view": view,
        "handoff_id": handoff_id,
        "step_rows": step_rows,
        "write_business": write_business,
        "write_args": {
            **write_business,
            "confirm": True,
            "plan_state": _PLAN_STATE,
        },
        "write_tool": step_rows["step_write"].action_id,
        "archive_directory": INVOICE_ARCHIVE_DIR,
        "archive_file_path": archive_file_path,
        "readback_template": readback_template,
        "readback_tool": step_rows["step_readback"].action_id,
        "readback_capability": capability_by_step["step_readback"],
        "factory": factory,
        "timestamp": timestamp,
        "write_task_id": write_task.task_id,
    }


def _execute_write(
    bundle: dict[str, Any],
    *,
    verifier: Any,
) -> tuple[Any, bool]:
    called = False

    async def _forward() -> ToolCallOutcome:
        nonlocal called
        called = True
        verifier.record_write_transport(bundle["write_args"])
        return ToolCallOutcome(
            is_error=False,
            content=(
                {
                    "type": "text",
                    "text": json.dumps({"status": "uploaded"}, sort_keys=True),
                },
            ),
        )

    async def _run() -> Any:
        return await execute_handoff_write(
            handoff_id=bundle["handoff_id"],
            actor=bundle["world"]["requester_p"],
            capability=(
                f"{bundle['step_rows']['step_write'].tool_contract_id}"
                f"@{bundle['step_rows']['step_write'].tool_contract_version}"
            ),
            tool_name=bundle["write_tool"],
            arguments=bundle["write_args"],
            config=B2ConnectorConfig(),
            forward=_forward,
            upstream_version="1.4.0",
            archive_verification=verifier,
            session_factory=bundle["factory"],
            now=bundle["timestamp"],
        )

    with scoped_connector_registry(bundle["world"]["finance_registry"]):
        result = asyncio.run(_run())
    return result, called


def _execute_readback(
    bundle: dict[str, Any],
    *,
    verifier: Any,
    call_id: str | None = None,
    now: Any | None = None,
) -> tuple[Any, int]:
    calls = 0

    async def _forward() -> ToolCallOutcome:
        nonlocal calls
        calls += 1
        return verifier.readback_transport(bundle["readback_template"])

    async def _run() -> Any:
        return await execute_handoff_readback(
            handoff_id=bundle["handoff_id"],
            actor=bundle["world"]["requester_p"],
            capability=bundle["readback_capability"],
            tool_name=bundle["readback_tool"],
            arguments=bundle["readback_template"],
            call_id=call_id or nc.new_call_id(),
            config=B2ConnectorConfig(),
            forward=_forward,
            upstream_version="1.4.0",
            archive_verification=verifier,
            session_factory=bundle["factory"],
            now=now or bundle["timestamp"],
        )

    with scoped_connector_registry(bundle["world"]["finance_registry"]):
        result = asyncio.run(_run())
    return result, calls


def _assert_failed_readback_is_clean(
    session: Session,
    bundle: dict[str, Any],
    *,
    failed_task_id: str,
) -> None:
    failed = _task(session, failed_task_id)
    assert failed.state == "failed"
    assert failed.stop_confirmed is True
    assert "readback_file" not in (failed.result or {})
    assert _active_lease_count(session, failed_task_id) == 0
    assert _attempt_count(session, failed_task_id) == 1
    handoff = _handoff(session, bundle["handoff_id"])
    assert handoff.status == "BOUND"
    assert handoff.readback_task_id == failed_task_id
    assert _step_output(session, handoff.step_row_id) is None
    write_task = _task(session, bundle["write_task_id"])
    assert write_task.state == "succeeded"


@dataclass(frozen=True)
class _StaleReadback:
    task_id: str
    worker_id: str
    fencing_token: int
    lease_expires_at: datetime


def _prepare_written_bundle(session: Session) -> tuple[dict[str, Any], _Verifier]:
    bundle = _prepare_bound_write(session)
    verifier = _Verifier()
    write_result, _ = _execute_write(bundle, verifier=verifier)
    assert write_result.kind == "terminal"
    session.commit()
    return bundle, verifier


def _stale_cleanup_failure_readback(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    bundle: dict[str, Any],
    verifier: _Verifier,
) -> _StaleReadback:
    real_lock = handoffs.lock_handoff
    cleanup_error = RuntimeError("synthetic failed readback cleanup")

    def _lock_fails_on_settle(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("phase") == "settle":
            raise OperationalError(
                "SELECT 1", {}, Exception("synthetic settle lock_timeout")
            )
        return real_lock(*args, **kwargs)

    def _cleanup_fails(*args: Any, **kwargs: Any) -> Any:
        raise cleanup_error

    with monkeypatch.context() as patch:
        patch.setattr(handoffs, "lock_handoff", _lock_fails_on_settle)
        patch.setattr(
            nextcloud_handoff,
            "_record_failed_handoff_readback",
            _cleanup_fails,
        )
        with pytest.raises(RuntimeError) as exc_info:
            _execute_readback(
                bundle,
                verifier=verifier,
                call_id=nc.new_call_id(),
            )
    assert exc_info.value is cleanup_error
    assert isinstance(exc_info.value.__cause__, OperationalError)

    session.rollback()
    handoff = _handoff(session, bundle["handoff_id"])
    task_id = handoff.readback_task_id
    assert task_id is not None
    stale = _task(session, task_id)
    assert stale.state == "running"
    assert stale.stop_confirmed is False
    assert "readback_file" not in (stale.result or {})
    assert _step_output(session, handoff.step_row_id) is None
    assert _active_lease_count(session, task_id) == 1
    assert (
        session.scalar(
            select(func.count(TaskAttempt.id)).where(
                TaskAttempt.task_id == task_id,
                TaskAttempt.ended_at.is_(None),
            )
        )
        == 1
    )
    lease = session.scalar(
        select(TaskLease)
        .where(
            TaskLease.task_id == task_id,
            TaskLease.released_at.is_(None),
        )
        .order_by(TaskLease.id.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    assert lease is not None
    return _StaleReadback(
        task_id=task_id,
        worker_id=str(lease.worker_id),
        fencing_token=int(lease.fencing_token),
        lease_expires_at=lease.lease_expires_at,
    )


@pytest.mark.parametrize(
    "verifier",
    [None, _Verifier(contract="unsupported-contract")],
    ids=["missing-verifier", "wrong-contract"],
)
def test_archive_write_rejects_unsupported_verifier_before_claim(
    session: Session,
    verifier: Any,
) -> None:
    bundle = _prepare_bound_write(session)
    before_task = _task(session, bundle["write_task_id"])
    assert before_task.state == "queued"

    with pytest.raises(nc.ConnectorRejected) as exc_info:
        _execute_write(bundle, verifier=verifier)
    assert exc_info.value.code == "archive_verification_unsupported"

    after_task = _task(session, bundle["write_task_id"])
    assert after_task.state == "queued"
    assert _attempt_count(session, bundle["write_task_id"]) == 0
    assert _active_lease_count(session, bundle["write_task_id"]) == 0
    assert _handoff(session, bundle["handoff_id"]).status == "BOUND"


@pytest.mark.parametrize(
    "bad_verifier",
    [
        _Verifier(upload_digest="sha256:not-a-digest"),
        _Verifier(upload_source="untrusted-files-list"),
        _Verifier(upload_intent_override="sha256:" + "c" * 64),
        _Verifier(upload_directory_override=OTHER_DIRECTORY),
        _Verifier(upload_file_path_override=OTHER_FULL_PATH),
        _Verifier(upload_version_override="v2"),
    ],
    ids=[
        "bad-digest",
        "bad-source",
        "wrong-intent",
        "wrong-directory",
        "wrong-file-path",
        "wrong-version",
    ],
)
def test_archive_write_rejects_invalid_locked_upload_evidence_before_claim(
    session: Session,
    bad_verifier: _Verifier,
) -> None:
    bundle = _prepare_bound_write(session)

    with pytest.raises(TaskError) as exc_info:
        _execute_write(bundle, verifier=bad_verifier)
    assert exc_info.value.reason_code == "evidence_missing"

    task = _task(session, bundle["write_task_id"])
    assert task.state == "queued"
    assert _attempt_count(session, bundle["write_task_id"]) == 0
    assert _active_lease_count(session, bundle["write_task_id"]) == 0
    assert bad_verifier.bind_calls
    assert "archive_write_intent" not in (task.result or {})


def test_success_persists_locked_intent_and_only_strong_readback_fact(
    session: Session,
) -> None:
    bundle = _prepare_bound_write(session)
    store = _SyntheticArchiveStore()
    verifier = _Verifier(store=store)
    write_result, write_called = _execute_write(bundle, verifier=verifier)
    assert write_called is True
    assert write_result.kind == "terminal"
    assert write_result.connector.kind == "completed"
    assert len(verifier.bind_calls) == 1

    session.commit()
    write_task = _task(session, bundle["write_task_id"])
    locked = write_task.result["archive_write_intent"]
    assert locked == {
        "verification_contract": ARCHIVE_VERIFICATION_CONTRACT_V1,
        "evidence_source": ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
        "intent_hash": _handoff(session, bundle["handoff_id"]).intent_hash,
        "directory": INVOICE_ARCHIVE_DIR,
        "file_path": bundle["archive_file_path"],
        "object_version": "v1",
        "content_sha256": UPLOAD_DIGEST,
    }
    assert verifier.bind_calls[0]["file_path"] == bundle["archive_file_path"]
    assert list(store.objects) == [bundle["archive_file_path"]]

    readback_result, readback_called = _execute_readback(
        bundle,
        verifier=verifier,
    )
    assert readback_called == 1
    assert readback_result.kind == "completed"
    assert len(verifier.verify_calls) == 1
    verify_call = verifier.verify_calls[0]
    locked_upload = verify_call["locked_upload_evidence"]
    assert locked_upload.file_path == bundle["archive_file_path"]
    assert locked_upload.content_sha256 == UPLOAD_DIGEST
    assert verify_call["outcome"].structured_content is None
    assert len(verify_call["outcome"].content) == 1
    raw_listing = verify_call["outcome"].content[0]["text"]
    assert verifier.file_id not in raw_listing
    assert UPLOAD_DIGEST not in raw_listing
    assert "fileid" not in raw_listing

    session.commit()
    handoff = _handoff(session, bundle["handoff_id"])
    assert handoff.status == "COMPLETED"
    readback_task = _task(session, handoff.readback_task_id)
    assert readback_task.state == "succeeded"
    fact = readback_task.result["readback_file"]
    assert fact == {
        "call_id": handoff.readback_call_id,
        "contract": ARCHIVE_VERIFICATION_CONTRACT_V1,
        "source": ARCHIVE_UPLOAD_EVIDENCE_SOURCE_V1,
        "file_id": verifier.file_id,
        "file_path": bundle["archive_file_path"],
        "object_version": "v1",
        "content_sha256": UPLOAD_DIGEST,
    }
    serialized = json.dumps(readback_task.result, sort_keys=True)
    assert '"fileid"' not in serialized
    assert '"files_list"' not in serialized
    assert "raw_secret_marker" not in serialized
    assert "must-not-persist" not in serialized

    output = _step_output(session, handoff.step_row_id)
    assert output is not None
    assert output.values_json == {"file_id": verifier.file_id}


@pytest.mark.parametrize(
    "failure_mode",
    [
        "verify-error",
        "digest-mismatch",
        "path-mismatch",
        "version-mismatch",
        "settle-error",
        "issue-error",
    ],
)
def test_readback_failure_is_atomic_and_independent_retry_succeeds(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    failure_mode: str,
) -> None:
    bundle = _prepare_bound_write(session)
    setup_verifier = _Verifier()
    write_result, _ = _execute_write(bundle, verifier=setup_verifier)
    assert write_result.kind == "terminal"
    session.commit()
    assert list(setup_verifier.store.objects) == [bundle["archive_file_path"]]
    handoff_before = _handoff(session, bundle["handoff_id"])
    old_readback_call = nc.new_call_id()

    observed_store = setup_verifier.store.mirrored()
    stored = next(iter(observed_store.objects.values()))
    if failure_mode == "verify-error":
        failing_verifier = _Verifier(
            store=observed_store,
            verify_error=RuntimeError("synthetic verifier failure"),
        )
    elif failure_mode == "digest-mismatch":
        observed_store.objects[stored.file_path] = _StoredObject(
            file_id=stored.file_id,
            file_path=stored.file_path,
            object_version=stored.object_version,
            content_sha256=OTHER_DIGEST,
        )
        failing_verifier = _Verifier(store=observed_store)
    elif failure_mode == "path-mismatch":
        observed_store.objects = {
            OTHER_FULL_PATH: _StoredObject(
                file_id=stored.file_id,
                file_path=OTHER_FULL_PATH,
                object_version=stored.object_version,
                content_sha256=stored.content_sha256,
            )
        }
        failing_verifier = _Verifier(store=observed_store)
    elif failure_mode == "version-mismatch":
        observed_store.objects[stored.file_path] = _StoredObject(
            file_id=stored.file_id,
            file_path=stored.file_path,
            object_version="v2",
            content_sha256=stored.content_sha256,
        )
        failing_verifier = _Verifier(store=observed_store)
    else:
        failing_verifier = _Verifier(store=observed_store)

    real_settle = handoffs.settle_call
    real_issue = nextcloud_handoff._issue_archive_handoff_output

    def _failing_settle(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("phase") == "readback":
            raise TaskError(
                "task_guard_rejected",
                "synthetic readback settle failure",
            )
        return real_settle(*args, **kwargs)

    def _failing_issue(*args: Any, **kwargs: Any) -> Any:
        raise TaskError(
            "task_guard_rejected",
            "synthetic StepOutput issuance failure",
        )

    with monkeypatch.context() as patch:
        if failure_mode == "settle-error":
            patch.setattr(handoffs, "settle_call", _failing_settle)
        elif failure_mode == "issue-error":
            patch.setattr(nextcloud_handoff, "_issue_archive_handoff_output", _failing_issue)
        with pytest.raises(TaskError) as exc_info:
            _execute_readback(
                bundle,
                verifier=failing_verifier,
                call_id=old_readback_call,
            )
        expected_reason = (
            "task_guard_rejected"
            if failure_mode in {"settle-error", "issue-error"}
            else "evidence_missing"
        )
        assert exc_info.value.reason_code == expected_reason

    failed_handoff = _handoff(session, bundle["handoff_id"])
    failed_task_id = failed_handoff.readback_task_id
    assert failed_task_id is not None
    _assert_failed_readback_is_clean(session, bundle, failed_task_id=failed_task_id)

    retry_verifier = _Verifier(store=setup_verifier.store.mirrored())
    retry_result, retry_calls = _execute_readback(
        bundle,
        verifier=retry_verifier,
    )
    assert retry_calls == 1
    assert retry_result.kind == "completed"

    session.commit()
    handoff_after = _handoff(session, bundle["handoff_id"])
    assert handoff_after.status == "COMPLETED"
    assert handoff_after.readback_task_id != failed_task_id
    assert _task(session, failed_task_id).state == "failed"
    assert _task(session, handoff_after.readback_task_id).state == "succeeded"
    output = _step_output(session, handoff_after.step_row_id)
    assert output is not None
    assert output.values_json == {"file_id": retry_verifier.file_id}
    assert _task(session, handoff_before.task_id).state == "succeeded"


def test_archive_readback_settle_lock_failure_never_commits_success(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A settle lock failure must cleanly fail an archive readback, not succeed it."""
    bundle = _prepare_bound_write(session)
    verifier = _Verifier()
    write_result, _ = _execute_write(bundle, verifier=verifier)
    assert write_result.kind == "terminal"
    session.commit()

    old_readback_call = nc.new_call_id()
    real_lock = handoffs.lock_handoff

    def _lock_fails_on_settle(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("phase") == "settle":
            raise OperationalError(
                "SELECT 1", {}, Exception("synthetic settle lock_timeout")
            )
        return real_lock(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(handoffs, "lock_handoff", _lock_fails_on_settle)
        with pytest.raises(OperationalError):
            _execute_readback(
                bundle,
                verifier=verifier,
                call_id=old_readback_call,
            )

    handoff_after_failure = _handoff(session, bundle["handoff_id"])
    failed_task_id = handoff_after_failure.readback_task_id
    assert failed_task_id is not None
    _assert_failed_readback_is_clean(
        session,
        bundle,
        failed_task_id=failed_task_id,
    )
    failed_task = _task(session, failed_task_id)
    assert (failed_task.result or {}).get("archive_output") is True
    assert _step_output(session, handoff_after_failure.step_row_id) is None

    retry_verifier = _Verifier(store=verifier.store.mirrored())
    retry_result, retry_calls = _execute_readback(
        bundle,
        verifier=retry_verifier,
    )
    assert retry_calls == 1
    assert retry_result.kind == "completed"

    session.commit()
    handoff_after_retry = _handoff(session, bundle["handoff_id"])
    assert handoff_after_retry.status == "COMPLETED"
    assert handoff_after_retry.readback_task_id != failed_task_id
    assert _task(session, failed_task_id).state == "failed"
    output = _step_output(session, handoff_after_retry.step_row_id)
    assert output is not None
    assert output.values_json == {"file_id": retry_verifier.file_id}


def test_archive_readback_cleanup_failure_recovers_open_attempt_before_replace(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed cleanup must surface, survive lease expiry, and recover by fencing."""
    bundle = _prepare_bound_write(session)
    verifier = _Verifier()
    write_result, _ = _execute_write(bundle, verifier=verifier)
    assert write_result.kind == "terminal"
    session.commit()

    old_readback_call = nc.new_call_id()
    real_lock = handoffs.lock_handoff
    cleanup_error = RuntimeError("synthetic failed readback cleanup")

    def _lock_fails_on_settle(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("phase") == "settle":
            raise OperationalError(
                "SELECT 1", {}, Exception("synthetic settle lock_timeout")
            )
        return real_lock(*args, **kwargs)

    def _cleanup_fails(*args: Any, **kwargs: Any) -> Any:
        raise cleanup_error

    with monkeypatch.context() as patch:
        patch.setattr(handoffs, "lock_handoff", _lock_fails_on_settle)
        patch.setattr(
            nextcloud_handoff,
            "_record_failed_handoff_readback",
            _cleanup_fails,
        )
        with pytest.raises(RuntimeError) as exc_info:
            _execute_readback(
                bundle,
                verifier=verifier,
                call_id=old_readback_call,
            )
    assert exc_info.value is cleanup_error
    assert isinstance(exc_info.value.__cause__, OperationalError)

    session.rollback()
    stale_handoff = _handoff(session, bundle["handoff_id"])
    stale_task_id = stale_handoff.readback_task_id
    assert stale_task_id is not None
    stale_task = _task(session, stale_task_id)
    assert stale_task.state == "running"
    assert stale_task.stop_confirmed is False
    assert _active_lease_count(session, stale_task_id) == 1
    stale_attempt = session.scalar(
        select(TaskAttempt)
        .where(TaskAttempt.task_id == stale_task_id)
        .order_by(TaskAttempt.attempt_number.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    assert stale_attempt is not None
    assert stale_attempt.attempt_number == stale_task.attempt == 1
    assert stale_attempt.ended_at is None
    assert "readback_file" not in (stale_task.result or {})
    assert stale_handoff.status == "BOUND"
    assert _step_output(session, stale_handoff.step_row_id) is None

    open_lease = session.scalar(
        select(TaskLease)
        .where(
            TaskLease.task_id == stale_task_id,
            TaskLease.released_at.is_(None),
        )
        .order_by(TaskLease.id.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    assert open_lease is not None
    recovery_now = open_lease.lease_expires_at + timedelta(seconds=1)
    recovery_actor = system_recovery_principal(
        bundle["world"]["org"].company.id
    )
    recoveries = worker.recover_expired_leases(
        session,
        actor=recovery_actor,
        now=recovery_now,
    )
    session.commit()
    assert any(
        recovery.task_id == stale_task_id
        and recovery.action == "entered_unknown"
        for recovery in recoveries
    )

    recovered_task = _task(session, stale_task_id)
    assert recovered_task.state == "unknown"
    assert _active_lease_count(session, stale_task_id) == 0
    open_attempts = list(
        session.scalars(
            select(TaskAttempt).where(
                TaskAttempt.task_id == stale_task_id,
                TaskAttempt.ended_at.is_(None),
            )
        )
    )
    assert len(open_attempts) == 1
    assert open_attempts[0].attempt_number == 1
    assert "readback_file" not in (recovered_task.result or {})
    assert _step_output(session, stale_handoff.step_row_id) is None

    retry_verifier = _Verifier(store=verifier.store.mirrored())
    retry_result, retry_calls = _execute_readback(
        bundle,
        verifier=retry_verifier,
        now=recovery_now,
    )
    assert retry_calls == 1
    assert retry_result.kind == "completed"

    session.commit()
    completed_handoff = _handoff(session, bundle["handoff_id"])
    assert completed_handoff.status == "COMPLETED"
    assert completed_handoff.readback_task_id != stale_task_id
    recovered_task = _task(session, stale_task_id)
    assert recovered_task.state == "failed"
    assert _active_lease_count(session, stale_task_id) == 0
    assert (
        session.scalar(
            select(func.count(TaskAttempt.id)).where(
                TaskAttempt.task_id == stale_task_id,
                TaskAttempt.ended_at.is_(None),
            )
        )
        == 0
    )
    output = _step_output(session, completed_handoff.step_row_id)
    assert output is not None
    assert output.values_json == {"file_id": retry_verifier.file_id}


def test_cancelled_archive_readback_cleanup_failure_waits_for_expiry_and_fences(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """cancel_requested must lose to unknown only after lease expiry, then reconcile."""
    bundle, verifier = _prepare_written_bundle(session)
    stale = _stale_cleanup_failure_readback(
        session,
        monkeypatch,
        bundle,
        verifier,
    )

    cancel_now = bundle["timestamp"] + timedelta(seconds=1)
    request_cancel(
        session,
        task_id=stale.task_id,
        actor=bundle["world"]["requester_p"],
        now=cancel_now,
    )
    session.commit()
    assert _task(session, stale.task_id).state == "cancel_requested"
    assert _active_lease_count(session, stale.task_id) == 1

    # A live lease must still reject replacement without mutating the stale task.
    rejected_verifier = _Verifier(store=verifier.store.mirrored())
    with pytest.raises(TaskError) as unexpired:
        _execute_readback(
            bundle,
            verifier=rejected_verifier,
            now=cancel_now + timedelta(seconds=1),
        )
    assert unexpired.value.reason_code == "task_idempotency_conflict"
    session.rollback()
    assert _task(session, stale.task_id).state == "cancel_requested"
    assert _active_lease_count(session, stale.task_id) == 1
    assert _handoff(session, bundle["handoff_id"]).readback_task_id == stale.task_id
    assert _step_output(
        session,
        _handoff(session, bundle["handoff_id"]).step_row_id,
    ) is None

    recovery_now = stale.lease_expires_at + timedelta(seconds=1)
    retry_verifier = _Verifier(store=verifier.store.mirrored())
    retry_result, retry_calls = _execute_readback(
        bundle,
        verifier=retry_verifier,
        now=recovery_now,
    )
    assert retry_calls == 1
    assert retry_result.kind == "completed"
    session.commit()

    completed_handoff = _handoff(session, bundle["handoff_id"])
    assert completed_handoff.status == "COMPLETED"
    assert completed_handoff.readback_task_id != stale.task_id
    recovered = _task(session, stale.task_id)
    assert recovered.state == "failed"
    assert recovered.stop_confirmed is True
    assert (recovered.result or {}).get("archive_output") is True
    assert (recovered.result or {}).get("reconcile_outcome") == "failed"
    assert (recovered.result or {}).get("side_effect_conclusion") == "NONE"
    assert "readback_file" not in (recovered.result or {})
    assert _active_lease_count(session, stale.task_id) == 0
    assert (
        session.scalar(
            select(func.count(TaskAttempt.id)).where(
                TaskAttempt.task_id == stale.task_id,
                TaskAttempt.ended_at.is_(None),
            )
        )
        == 0
    )

    transitions = [
        (event.event_type, event.from_state, event.to_state)
        for event in session.scalars(
            select(TaskEvent)
            .where(TaskEvent.task_id == stale.task_id)
            .order_by(TaskEvent.sequence.asc())
        )
    ]
    assert transitions[-2:] == [
        ("execution.lost", "cancel_requested", "unknown"),
        ("reconcile.failed", "unknown", "failed"),
    ]

    leases = list(
        session.scalars(
            select(TaskLease)
            .where(TaskLease.task_id == stale.task_id)
            .order_by(TaskLease.id.asc())
        )
    )
    assert leases[0].fencing_token == stale.fencing_token
    assert leases[-1].fencing_token > stale.fencing_token
    assert all(lease.released_at is not None for lease in leases)

    # The old worker generation is fenced out after recovery.
    with pytest.raises(TaskError) as stale_token:
        record_attempt_result(
            session,
            task_id=stale.task_id,
            actor=system_recovery_principal(bundle["world"]["org"].company.id),
            outcome="lost",
            worker_id=stale.worker_id,
            fencing_token=stale.fencing_token,
            now=recovery_now + timedelta(seconds=1),
        )
    assert stale_token.value.reason_code == "task_fencing_token_stale"
    session.rollback()
    assert _task(session, stale.task_id).state == "failed"
    assert _task(session, completed_handoff.readback_task_id).state == "succeeded"
    output = _step_output(session, completed_handoff.step_row_id)
    assert output is not None
    assert output.values_json == {"file_id": retry_verifier.file_id}


@pytest.mark.parametrize("target_state", ["dispatched", "running", "unknown"])
def test_archive_readback_recovery_closes_every_other_unreconciled_state(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
    target_state: str,
) -> None:
    """Every unreconciled archive readback state can be fenced and replaced."""
    bundle, verifier = _prepare_written_bundle(session)
    if target_state == "dispatched":
        class _CrashAfterDispatch(RuntimeError):
            pass

        # Exercise a worker stalled in the real dispatched state: claim and
        # start-attempt are committed with authorization and binding, while
        # the running transition never occurs before the transport crashes.
        def _stall_before_running(
            db: Session,
            *args: Any,
            **kwargs: Any,
        ) -> Any:
            del args
            return db.scalar(
                select(Task)
                .where(Task.task_id == kwargs["task_id"])
                .with_for_update()
                .execution_options(populate_existing=True)
            )

        def _crash_before_readback(*args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            raise _CrashAfterDispatch("synthetic crash after dispatch")

        with monkeypatch.context() as patch:
            patch.setattr(nc, "mark_running", _stall_before_running)
            patch.setattr(verifier, "readback_transport", _crash_before_readback)
            with pytest.raises(_CrashAfterDispatch):
                _execute_readback(
                    bundle,
                    verifier=verifier,
                    call_id=nc.new_call_id(),
                )
        session.rollback()
        handoff = _handoff(session, bundle["handoff_id"])
        task_id = handoff.readback_task_id
        assert task_id is not None
        stale_task = _task(session, task_id)
        assert stale_task.state == "dispatched"
        assert (stale_task.result or {}).get("archive_output") is True
        lease = session.scalar(
            select(TaskLease)
            .where(
                TaskLease.task_id == task_id,
                TaskLease.released_at.is_(None),
            )
            .order_by(TaskLease.id.desc())
            .limit(1)
            .execution_options(populate_existing=True)
        )
        assert lease is not None
        stale = _StaleReadback(
            task_id=task_id,
            worker_id=str(lease.worker_id),
            fencing_token=int(lease.fencing_token),
            lease_expires_at=lease.lease_expires_at,
        )
    else:
        stale = _stale_cleanup_failure_readback(
            session,
            monkeypatch,
            bundle,
            verifier,
        )
        if target_state == "unknown":
            record_attempt_result(
                session,
                task_id=stale.task_id,
                actor=bundle["world"]["requester_p"],
                outcome="lost",
                evidence_refs=("evidence:worker_lease_expired_lost",),
                worker_id=stale.worker_id,
                fencing_token=stale.fencing_token,
                now=bundle["timestamp"] + timedelta(seconds=1),
            )
            session.commit()
    assert _task(session, stale.task_id).state == target_state

    recovery_now = stale.lease_expires_at + timedelta(seconds=1)
    retry_verifier = _Verifier(store=verifier.store.mirrored())
    retry_result, retry_calls = _execute_readback(
        bundle,
        verifier=retry_verifier,
        now=recovery_now,
    )
    assert retry_calls == 1
    assert retry_result.kind == "completed"
    session.commit()

    completed_handoff = _handoff(session, bundle["handoff_id"])
    assert completed_handoff.status == "COMPLETED"
    assert completed_handoff.readback_task_id != stale.task_id
    recovered = _task(session, stale.task_id)
    assert recovered.state == "failed"
    assert "readback_file" not in (recovered.result or {})
    assert _active_lease_count(session, stale.task_id) == 0
    assert (
        session.scalar(
            select(func.count(TaskAttempt.id)).where(
                TaskAttempt.task_id == stale.task_id,
                TaskAttempt.ended_at.is_(None),
            )
        )
        == 0
    )
    transitions = [
        (event.event_type, event.from_state, event.to_state)
        for event in session.scalars(
            select(TaskEvent)
            .where(TaskEvent.task_id == stale.task_id)
            .order_by(TaskEvent.sequence.asc())
        )
    ]
    assert transitions[-1] == ("reconcile.failed", "unknown", "failed")
    if target_state == "unknown":
        assert ("execution.lost", "running", "unknown") in transitions
    else:
        assert ("execution.lost", target_state, "unknown") in transitions
    output = _step_output(session, completed_handoff.step_row_id)
    assert output is not None
    assert output.values_json == {"file_id": retry_verifier.file_id}


def test_whole_request_cancel_blocks_archive_readback_replacement(
    session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whole-plan cancellation must keep the expired readback unrecoverable."""
    bundle, verifier = _prepare_written_bundle(session)
    stale = _stale_cleanup_failure_readback(
        session,
        monkeypatch,
        bundle,
        verifier,
    )
    cancel_now = bundle["timestamp"] + timedelta(seconds=1)
    cancelled = cancel_invoice_request(
        session,
        bundle["world"],
        bundle["ctx"],
        now=cancel_now,
    )
    session.commit()
    assert cancelled["cancelled"] is True
    assert _task(session, stale.task_id).state == "running"
    before_task_ids = set(session.scalars(select(Task.task_id)))

    recovery_now = stale.lease_expires_at + timedelta(seconds=1)
    retry_verifier = _Verifier(store=verifier.store.mirrored())
    with pytest.raises(TaskError) as blocked:
        _execute_readback(
            bundle,
            verifier=retry_verifier,
            now=recovery_now,
        )
    assert blocked.value.reason_code == "task_terminal_state_immutable"
    assert blocked.value.context.get("reason") == "request_cancelled"

    session.rollback()
    assert set(session.scalars(select(Task.task_id))) == before_task_ids
    handoff = _handoff(session, bundle["handoff_id"])
    assert handoff.status == "BOUND"
    assert handoff.readback_task_id == stale.task_id
    assert _task(session, stale.task_id).state == "running"
    assert _step_output(session, handoff.step_row_id) is None
