"""ORM models for three-layer deduplication (Issue #168 / P1D-1).

Matches migration ``0019_requests_and_ops`` column-for-column,
constraint-for-constraint and index-for-index.  Explicitly imports every
referenced model module so standalone import satisfies ``test_model_imports.py``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

# Explicit imports so standalone model-module import resolves every FK target.
import app.db.models.organization  # noqa: F401
import app.dispatch.catalog.models  # noqa: F401
import app.identity.models  # noqa: F401
import app.tasks.models  # noqa: F401
from app.db.base import Base

__all__ = [
    "BUSINESS_OPERATION_STATUSES",
    "CALL_ROLE_VALUES",
    "CLARIFICATION_SCOPES",
    "CLARIFICATION_STATUSES",
    "KEY_ORIGINS",
    "RELATION_KINDS",
    "REQUEST_STATUSES",
    "BusinessOperation",
    "BusinessOperationTask",
    "ClarificationQuestion",
    "HubRequest",
]

REQUEST_STATUSES: frozenset[str] = frozenset(
    {"accepted", "awaiting_input", "in_progress", "completed", "failed", "cancelled"}
)
BUSINESS_OPERATION_STATUSES: frozenset[str] = frozenset(
    {
        "open",
        "in_flight",
        "succeeded",
        "failed_no_side_effects",
        "unknown",
        "superseded",
        "compensated",
    }
)
CALL_ROLE_VALUES: frozenset[str] = frozenset(
    {"preview", "primary_write", "verify_readback", "compensation"}
)
KEY_ORIGINS: frozenset[str] = frozenset({"natural", "generated"})
RELATION_KINDS: frozenset[str] = frozenset({"replacement", "compensation"})
CLARIFICATION_SCOPES: frozenset[str] = frozenset({"plan", "task"})
CLARIFICATION_STATUSES: frozenset[str] = frozenset(
    {"pending", "answered", "expired", "cancelled"}
)

_REQUEST_ID_PATTERN = r"^req_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_OPERATION_ID_PATTERN = r"^op_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_QUESTION_ID_PATTERN = r"^clarq_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_STEP_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
_PRINCIPAL_PERSON_PATTERN = r"^prin_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SOURCE_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
_DOMAIN_PATTERN = r"^[a-z][a-z0-9_.-]{0,63}$"
_ACTION_PATTERN = r"^[a-z][a-z0-9_.-]{0,127}$"
_SHA256_HEX = r"^[a-f0-9]{64}$"
_SHA256_PREFIXED = r"^sha256:[a-f0-9]{64}$"


class HubRequest(Base):
    """Idempotent client request record (Layer 1 of three-layer deduplication)."""

    __tablename__ = "requests"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(Text, nullable=False)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_requests_company_id_companies",
        ),
        nullable=False,
    )
    requester_principal_id: Mapped[str] = mapped_column(Text, nullable=False)
    requester_employee_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_requests_requester_employee_id_employees",
        ),
        nullable=True,
    )
    source: Mapped[str] = mapped_column(Text, nullable=False)
    source_channel_binding_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "employee_channel_bindings.id",
            ondelete="RESTRICT",
            name="fk_requests_source_channel_binding_id_bindings",
        ),
        nullable=True,
    )
    source_token_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "hub_tokens.token_id",
            ondelete="RESTRICT",
            name="fk_requests_source_token_id_hub_tokens",
        ),
        nullable=True,
    )
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False)
    input_hash: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_input: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    input_revision: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    plan_revision: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    input_versions: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'accepted'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint("request_id", name="uq_requests_request_id"),
        UniqueConstraint("id", "company_id", name="uq_requests_id_company"),
        UniqueConstraint(
            "company_id",
            "requester_principal_id",
            "source",
            "idempotency_key",
            name="uq_requests_company_principal_source_idem",
        ),
        CheckConstraint(
            f"request_id ~ '{_REQUEST_ID_PATTERN}'",
            name="request_id_format",
        ),
        CheckConstraint(
            "length(trim(requester_principal_id)) > 0",
            name="requester_principal_nonempty",
        ),
        CheckConstraint(f"source ~ '{_SOURCE_PATTERN}'", name="source_format"),
        CheckConstraint(
            "length(trim(idempotency_key)) > 0 AND length(idempotency_key) <= 128",
            name="idempotency_key_bounds",
        ),
        CheckConstraint(f"input_hash ~ '{_SHA256_HEX}'", name="input_hash_format"),
        CheckConstraint("input_revision >= 1", name="input_revision_positive"),
        CheckConstraint("plan_revision >= 1", name="plan_revision_positive"),
        CheckConstraint(
            "jsonb_typeof(input_versions) = 'array'",
            name="input_versions_array",
        ),
        CheckConstraint(
            "status IN ('accepted', 'awaiting_input', 'in_progress', 'completed', 'failed', 'cancelled')",
            name="status_allowed",
        ),
        Index("ix_requests_company_id", "company_id"),
        Index(
            "ix_requests_company_requester",
            "company_id",
            "requester_principal_id",
        ),
        Index(
            "ix_requests_source_channel_binding_id",
            "source_channel_binding_id",
        ),
        Index("ix_requests_source_token_id", "source_token_id"),
    )


class BusinessOperation(Base):
    """Durable business operation key & locked content fingerprint (Layer 2)."""

    __tablename__ = "business_operations"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    operation_id: Mapped[str] = mapped_column(Text, nullable=False)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_business_operations_company_id_companies",
        ),
        nullable=False,
    )
    service_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "dispatch_services.id",
            ondelete="RESTRICT",
            name="fk_business_operations_service_id_dispatch_services",
        ),
        nullable=False,
    )
    operation_key: Mapped[str] = mapped_column(Text, nullable=False)
    natural_business_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    key_origin: Mapped[str] = mapped_column(Text, nullable=False)
    business_domain: Mapped[str] = mapped_column(Text, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    operation_fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    canonical_content: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    parent_operation_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    relation_kind: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_request_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    active_writer_task_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_business_operations_active_writer_task_id_tasks",
        ),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'open'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["parent_operation_id", "company_id"],
            ["business_operations.id", "business_operations.company_id"],
            ondelete="RESTRICT",
            name="fk_business_operations_parent_company",
        ),
        ForeignKeyConstraint(
            ["first_request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_business_operations_first_request_company",
        ),
        UniqueConstraint("operation_id", name="uq_business_operations_operation_id"),
        UniqueConstraint(
            "id",
            "company_id",
            name="uq_business_operations_id_company",
        ),
        UniqueConstraint(
            "company_id",
            "service_id",
            "operation_key",
            name="uq_business_operations_company_service_key",
        ),
        CheckConstraint(
            f"operation_id ~ '{_OPERATION_ID_PATTERN}'",
            name="operation_id_format",
        ),
        CheckConstraint(
            "length(trim(operation_key)) > 0 AND length(operation_key) <= 255",
            name="operation_key_bounds",
        ),
        CheckConstraint(
            "natural_business_key IS NULL OR "
            "(length(trim(natural_business_key)) > 0 AND length(natural_business_key) <= 255)",
            name="natural_business_key_bounds",
        ),
        CheckConstraint(
            "key_origin IN ('natural', 'generated')",
            name="key_origin_allowed",
        ),
        CheckConstraint(
            f"business_domain ~ '{_DOMAIN_PATTERN}'",
            name="business_domain_format",
        ),
        CheckConstraint(f"action ~ '{_ACTION_PATTERN}'", name="action_format"),
        CheckConstraint(
            f"operation_fingerprint ~ '{_SHA256_HEX}'",
            name="operation_fingerprint_format",
        ),
        CheckConstraint(
            "(parent_operation_id IS NULL AND relation_kind IS NULL) OR "
            "(parent_operation_id IS NOT NULL AND relation_kind IN ('replacement', 'compensation'))",
            name="relation_paired",
        ),
        CheckConstraint(
            "status IN ('open', 'in_flight', 'succeeded', 'failed_no_side_effects', "
            "'unknown', 'superseded', 'compensated')",
            name="status_allowed",
        ),
        Index("ix_business_operations_company_id", "company_id"),
        Index(
            "ix_business_operations_company_natural_key",
            "company_id",
            "natural_business_key",
            postgresql_where=text("natural_business_key IS NOT NULL"),
        ),
        Index(
            "ix_business_operations_active_writer_task_id",
            "active_writer_task_id",
        ),
        Index(
            "ix_business_operations_parent_operation_id",
            "parent_operation_id",
        ),
        Index("ix_business_operations_first_request_id", "first_request_id"),
    )


class BusinessOperationTask(Base):
    """Append-only linkage between a BusinessOperation and each Task (Layer 3)."""

    __tablename__ = "business_operation_tasks"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_business_operation_tasks_company_id_companies",
        ),
        nullable=False,
    )
    operation_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    request_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    task_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_business_operation_tasks_task_id_tasks",
        ),
        nullable=False,
    )
    call_role: Mapped[str] = mapped_column(Text, nullable=False)
    target_object_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_round: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["operation_id", "company_id"],
            ["business_operations.id", "business_operations.company_id"],
            ondelete="RESTRICT",
            name="fk_business_operation_tasks_operation_company",
        ),
        ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_business_operation_tasks_request_company",
        ),
        UniqueConstraint("task_id", name="uq_business_operation_tasks_task_id"),
        UniqueConstraint(
            "operation_id",
            "task_id",
            name="uq_business_operation_tasks_operation_task",
        ),
        CheckConstraint(
            "call_role IN ('preview', 'primary_write', 'verify_readback', 'compensation')",
            name="call_role_allowed",
        ),
        CheckConstraint(
            "verification_round IS NULL OR verification_round >= 1",
            name="verification_round_positive",
        ),
        Index("ix_business_operation_tasks_company_id", "company_id"),
        Index("ix_business_operation_tasks_operation_id", "operation_id"),
        Index("ix_business_operation_tasks_request_id", "request_id"),
    )


class ClarificationQuestion(Base):
    """Unified plan-level and task-level clarification prompt (Issue #194 / P3-2).

    Matches migration ``0024_clarification_questions`` column-for-column,
    constraint-for-constraint, and index-for-index.
    """

    __tablename__ = "clarification_questions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    question_id: Mapped[str] = mapped_column(Text, nullable=False)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_clarification_questions_company_id_companies",
        ),
        nullable=False,
    )
    request_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    requester_principal_id: Mapped[str] = mapped_column(Text, nullable=False)
    requester_employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_clarification_questions_requester_employee_id_employees",
        ),
        nullable=False,
    )
    scope: Mapped[str] = mapped_column(Text, nullable=False)
    plan_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    step_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    task_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_clarification_questions_task_id_tasks",
        ),
        nullable=True,
    )
    task_state_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    task_payload_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    prompt: Mapped[str] = mapped_column(Text, nullable=False)
    field_schema: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    allowed_fields: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    channel_binding: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'pending'")
    )
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    answered_by_principal_id: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )
    answered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    answer_summary: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    answer_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_input_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result_plan_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result_task_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_clarification_questions_request_company",
        ),
        UniqueConstraint(
            "question_id",
            name="uq_clarification_questions_question_id",
        ),
        UniqueConstraint(
            "id",
            "company_id",
            name="uq_clarification_questions_id_company",
        ),
        CheckConstraint(
            f"question_id ~ '{_QUESTION_ID_PATTERN}'",
            name="question_id_format",
        ),
        CheckConstraint(
            f"requester_principal_id ~ '{_PRINCIPAL_PERSON_PATTERN}'",
            name="requester_principal_format",
        ),
        CheckConstraint("scope IN ('plan', 'task')", name="scope_allowed"),
        CheckConstraint("plan_revision >= 1", name="plan_revision_positive"),
        CheckConstraint(
            f"step_id IS NULL OR step_id ~ '{_STEP_ID_PATTERN}'",
            name="step_id_format",
        ),
        CheckConstraint(
            "task_state_revision IS NULL OR task_state_revision >= 1",
            name="task_state_revision_positive",
        ),
        CheckConstraint(
            f"task_payload_hash IS NULL OR task_payload_hash ~ '{_SHA256_PREFIXED}'",
            name="task_payload_hash_format",
        ),
        CheckConstraint(
            "(scope = 'plan' AND task_id IS NULL AND task_state_revision IS NULL "
            "AND task_payload_hash IS NULL) OR "
            "(scope = 'task' AND task_id IS NOT NULL AND task_state_revision IS NOT NULL "
            "AND task_payload_hash IS NOT NULL)",
            name="scope_binding_coherence",
        ),
        CheckConstraint(
            "length(trim(prompt)) > 0 AND length(prompt) <= 1000",
            name="prompt_bounds",
        ),
        CheckConstraint(
            "jsonb_typeof(field_schema) = 'object' AND field_schema <> '{}'::jsonb",
            name="field_schema_nonempty_object",
        ),
        CheckConstraint(
            "jsonb_typeof(allowed_fields) = 'array' "
            "AND jsonb_array_length(allowed_fields) >= 1 "
            "AND jsonb_array_length(allowed_fields) <= 20",
            name="allowed_fields_bounds",
        ),
        CheckConstraint(
            "channel_binding IS NULL OR jsonb_typeof(channel_binding) = 'object'",
            name="channel_binding_object",
        ),
        CheckConstraint(
            "status IN ('pending', 'answered', 'expired', 'cancelled')",
            name="status_allowed",
        ),
        CheckConstraint("expires_at > issued_at", name="expires_after_issued"),
        CheckConstraint(
            f"answered_by_principal_id IS NULL OR answered_by_principal_id ~ '{_PRINCIPAL_PERSON_PATTERN}'",
            name="answered_by_format",
        ),
        CheckConstraint(
            "answer_summary IS NULL OR jsonb_typeof(answer_summary) = 'object'",
            name="answer_summary_object",
        ),
        CheckConstraint(
            f"answer_hash IS NULL OR answer_hash ~ '{_SHA256_PREFIXED}'",
            name="answer_hash_format",
        ),
        CheckConstraint(
            "result_input_revision IS NULL OR result_input_revision >= 1",
            name="result_input_revision_positive",
        ),
        CheckConstraint(
            "result_plan_revision IS NULL OR result_plan_revision >= 1",
            name="result_plan_revision_positive",
        ),
        CheckConstraint(
            "result_task_revision IS NULL OR result_task_revision >= 1",
            name="result_task_revision_positive",
        ),
        CheckConstraint(
            "status <> 'answered' OR ("
            "answered_by_principal_id IS NOT NULL "
            "AND answered_at IS NOT NULL "
            "AND answer_hash IS NOT NULL "
            "AND answer_summary IS NOT NULL)",
            name="answered_fields_required",
        ),
        CheckConstraint(
            "status NOT IN ('pending', 'expired', 'cancelled') OR ("
            "answered_by_principal_id IS NULL "
            "AND answered_at IS NULL "
            "AND answer_hash IS NULL)",
            name="unanswered_fields_null",
        ),
        CheckConstraint(
            "status <> 'answered' OR scope <> 'plan' OR ("
            "result_input_revision IS NOT NULL "
            "AND result_plan_revision IS NOT NULL "
            "AND result_task_revision IS NULL)",
            name="answered_plan_result_coherence",
        ),
        CheckConstraint(
            "status <> 'answered' OR scope <> 'task' OR ("
            "result_task_revision IS NOT NULL "
            "AND result_input_revision IS NULL "
            "AND result_plan_revision IS NULL)",
            name="answered_task_result_coherence",
        ),
        Index(
            "ix_clarification_questions_company_request",
            "company_id",
            "request_id",
            "status",
        ),
        Index(
            "ix_clarification_questions_task_status",
            "task_id",
            "status",
            postgresql_where=text("task_id IS NOT NULL"),
        ),
        Index(
            "ix_clarification_questions_expires_at",
            "expires_at",
            postgresql_where=text("status = 'pending'"),
        ),
        Index(
            "ix_clarification_questions_requester",
            "company_id",
            "requester_employee_id",
            "status",
        ),
    )


# ---------------------------------------------------------------------------
# Phase 4 · P4-1 (Issue #198): static DAG plans, immutable steps,
# historical step-task bindings, and append-only call budget ledger.
# Matches migration ``0026_static_dag`` column-for-column,
# constraint-for-constraint, and index-for-index.
# ---------------------------------------------------------------------------

from decimal import Decimal  # noqa: E402

from sqlalchemy import Numeric  # noqa: E402

PLAN_MAX_EXPANDED_STEPS = 10
PLAN_REVISION_STATES: frozenset[str] = frozenset(
    {"pending", "active", "superseded", "closed"}
)
PLAN_STATUSES: frozenset[str] = frozenset(
    {
        "awaiting_input",
        "awaiting_authorization",
        "awaiting_approval",
        "awaiting_confirmation",
        "running",
        "reconciling",
        "needs_human",
        "succeeded",
        "partially_succeeded",
        "failed",
        "cancelled",
    }
)
PLAN_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"succeeded", "partially_succeeded", "failed", "cancelled"}
)
PLAN_STEP_BINDING_STATUSES: frozenset[str] = frozenset(
    {"active", "superseded", "closed"}
)

_PLAN_ID_PATTERN = r"^plan_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_CALL_ID_PATTERN = r"^call_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_REQUESTER_PRINCIPAL_PATTERN = r"^(prin|svc)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_OWNER_PRINCIPAL_PATTERN = r"^(prin|role)_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SERVICE_KEY_PATTERN = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
_SEMVER_PATTERN = r"^[0-9]+\.[0-9]+\.[0-9]+$"
_PLAN_STATUSES_SQL = (
    "'awaiting_input', 'awaiting_authorization', 'awaiting_approval', "
    "'awaiting_confirmation', 'running', 'reconciling', 'needs_human', "
    "'succeeded', 'partially_succeeded', 'failed', 'cancelled'"
)
_PLAN_TERMINAL_STATUSES_SQL = (
    "'succeeded', 'partially_succeeded', 'failed', 'cancelled'"
)


class Plan(Base):
    """Immutable-content execution plan revision anchored to ``requests.input_revision``.

    Each request owns an independent ``revision`` sequence sharing one
    ``plan_id``, with at most one ``active`` revision at any time.
    """

    __tablename__ = "plans"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    plan_id: Mapped[str] = mapped_column(Text, nullable=False)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_plans_company_id_companies",
        ),
        nullable=False,
    )
    request_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    input_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    plan_hash: Mapped[str] = mapped_column(Text, nullable=False)
    canonical_plan: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    requester_principal_id: Mapped[str] = mapped_column(Text, nullable=False)
    requester_employee_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_plans_requester_employee_id_employees",
        ),
        nullable=True,
    )
    owner_principal_id: Mapped[str] = mapped_column(Text, nullable=False)
    owner_employee_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_plans_owner_employee_id_employees",
        ),
        nullable=True,
    )
    deadline_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    budget_max_steps: Mapped[int] = mapped_column(Integer, nullable=False)
    budget_max_calls: Mapped[int] = mapped_column(Integer, nullable=False)
    budget_max_cost_units: Mapped[Decimal | None] = mapped_column(
        Numeric(precision=18, scale=6), nullable=True
    )
    budget_max_runtime_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    step_count: Mapped[int] = mapped_column(Integer, nullable=False)
    revision_state: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'pending'")
    )
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'awaiting_authorization'")
    )
    status_summary: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    superseded_by_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    activated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    superseded_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_plans_request_company",
        ),
        UniqueConstraint("plan_id", "revision", name="uq_plans_plan_id_revision"),
        UniqueConstraint("request_id", "revision", name="uq_plans_request_revision"),
        UniqueConstraint(
            "id",
            "company_id",
            "request_id",
            "plan_id",
            "revision",
            name="uq_plans_identity",
        ),
        CheckConstraint(f"plan_id ~ '{_PLAN_ID_PATTERN}'", name="plan_id_format"),
        CheckConstraint("revision >= 1", name="revision_positive"),
        CheckConstraint("input_revision >= 1", name="input_revision_positive"),
        CheckConstraint(f"plan_hash ~ '{_SHA256_PREFIXED}'", name="plan_hash_format"),
        CheckConstraint(
            "jsonb_typeof(canonical_plan) = 'object' AND canonical_plan <> '{}'::jsonb",
            name="canonical_plan_object",
        ),
        CheckConstraint(
            f"requester_principal_id ~ '{_REQUESTER_PRINCIPAL_PATTERN}'",
            name="requester_principal_format",
        ),
        CheckConstraint(
            f"owner_principal_id ~ '{_OWNER_PRINCIPAL_PATTERN}'",
            name="owner_principal_format",
        ),
        CheckConstraint(
            "owner_principal_id NOT LIKE 'prin_%' OR owner_employee_id IS NOT NULL",
            name="owner_person_requires_employee",
        ),
        CheckConstraint(
            f"budget_max_steps >= 1 AND budget_max_steps <= {PLAN_MAX_EXPANDED_STEPS}",
            name="budget_max_steps_bounds",
        ),
        CheckConstraint(
            "budget_max_calls >= 1 AND budget_max_calls <= 1000",
            name="budget_max_calls_bounds",
        ),
        CheckConstraint(
            "budget_max_cost_units IS NULL OR budget_max_cost_units >= 0",
            name="budget_max_cost_non_negative",
        ),
        CheckConstraint(
            "budget_max_runtime_seconds >= 1 AND budget_max_runtime_seconds <= 86400",
            name="budget_max_runtime_bounds",
        ),
        CheckConstraint(
            f"step_count >= 1 AND step_count <= {PLAN_MAX_EXPANDED_STEPS} "
            "AND step_count <= budget_max_steps",
            name="step_count_bounds",
        ),
        CheckConstraint(
            "revision_state IN ('pending', 'active', 'superseded', 'closed')",
            name="revision_state_allowed",
        ),
        CheckConstraint(f"status IN ({_PLAN_STATUSES_SQL})", name="status_allowed"),
        CheckConstraint(
            "status_summary IS NULL OR jsonb_typeof(status_summary) = 'object'",
            name="status_summary_object",
        ),
        CheckConstraint(
            "superseded_by_revision IS NULL OR superseded_by_revision > revision",
            name="superseded_revision_forward",
        ),
        CheckConstraint(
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
            name="revision_state_timestamps",
        ),
        Index(
            "uq_plans_active_request",
            "request_id",
            unique=True,
            postgresql_where=text("revision_state = 'active'"),
        ),
        Index("ix_plans_company_id", "company_id"),
        Index("ix_plans_company_status", "company_id", "status"),
        Index("ix_plans_request_revision_state", "request_id", "revision_state"),
        Index("ix_plans_owner_employee_id", "owner_employee_id"),
        Index("ix_plans_requester_employee_id", "requester_employee_id"),
    )


class PlanStep(Base):
    """Fully immutable expanded authorized call step inside a ``Plan`` revision."""

    __tablename__ = "plan_steps"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    plan_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    company_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    request_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_id: Mapped[str] = mapped_column(Text, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    step_id: Mapped[str] = mapped_column(Text, nullable=False)
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    action_id: Mapped[str] = mapped_column(Text, nullable=False)
    call_role: Mapped[str] = mapped_column(Text, nullable=False)
    service_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "dispatch_services.id",
            ondelete="RESTRICT",
            name="fk_plan_steps_service_id_dispatch_services",
        ),
        nullable=False,
    )
    capability_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "dispatch_capabilities.id",
            ondelete="RESTRICT",
            name="fk_plan_steps_capability_id_dispatch_capabilities",
        ),
        nullable=False,
    )
    service_key: Mapped[str] = mapped_column(Text, nullable=False)
    tool_contract_id: Mapped[str] = mapped_column(Text, nullable=False)
    tool_contract_version: Mapped[str] = mapped_column(Text, nullable=False)
    tool_contract_hash: Mapped[str] = mapped_column(Text, nullable=False)
    operation_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    operation_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    operation_fingerprint: Mapped[str | None] = mapped_column(Text, nullable=True)
    depends_on: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    resource_scope: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    argument_template: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    allowed_input_fields: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    allowed_output_fields: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    completion_condition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    estimated_calls: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    estimated_cost_units: Mapped[Decimal] = mapped_column(
        Numeric(precision=18, scale=6), nullable=False, server_default=text("0")
    )
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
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
        ForeignKeyConstraint(
            ["operation_id", "company_id"],
            ["business_operations.id", "business_operations.company_id"],
            ondelete="RESTRICT",
            name="fk_plan_steps_operation_company",
        ),
        UniqueConstraint(
            "plan_id",
            "revision",
            "step_id",
            name="uq_plan_steps_plan_rev_step",
        ),
        UniqueConstraint(
            "plan_row_id",
            "step_order",
            name="uq_plan_steps_plan_row_order",
        ),
        UniqueConstraint(
            "id",
            "company_id",
            "request_id",
            "plan_id",
            "revision",
            "step_id",
            name="uq_plan_steps_identity",
        ),
        CheckConstraint(f"step_id ~ '{_STEP_ID_PATTERN}'", name="step_id_format"),
        CheckConstraint(
            f"step_order >= 0 AND step_order < {PLAN_MAX_EXPANDED_STEPS}",
            name="step_order_bounds",
        ),
        CheckConstraint(f"action_id ~ '{_ACTION_PATTERN}'", name="action_id_format"),
        CheckConstraint(
            "call_role IN ('preview', 'primary_write', 'verify_readback', 'compensation')",
            name="call_role_allowed",
        ),
        CheckConstraint(
            f"service_key ~ '{_SERVICE_KEY_PATTERN}'",
            name="service_key_format",
        ),
        CheckConstraint(
            f"tool_contract_id ~ '{_SERVICE_KEY_PATTERN}'",
            name="tool_contract_id_format",
        ),
        CheckConstraint(
            f"tool_contract_version ~ '{_SEMVER_PATTERN}'",
            name="tool_contract_version_format",
        ),
        CheckConstraint(
            f"tool_contract_hash ~ '{_SHA256_HEX}'",
            name="tool_contract_hash_format",
        ),
        CheckConstraint(
            "operation_key IS NULL OR "
            "(length(trim(operation_key)) > 0 AND length(operation_key) <= 255)",
            name="operation_key_bounds",
        ),
        CheckConstraint(
            f"operation_fingerprint IS NULL OR operation_fingerprint ~ '{_SHA256_HEX}'",
            name="operation_fingerprint_format",
        ),
        CheckConstraint(
            "(operation_key IS NULL) = (operation_fingerprint IS NULL)",
            name="operation_pair",
        ),
        CheckConstraint(
            "operation_id IS NULL OR "
            "(operation_key IS NOT NULL AND operation_fingerprint IS NOT NULL)",
            name="operation_id_requires_key",
        ),
        CheckConstraint(
            "jsonb_typeof(depends_on) = 'array'",
            name="depends_on_array",
        ),
        CheckConstraint(
            "jsonb_typeof(resource_scope) = 'object' AND resource_scope <> '{}'::jsonb",
            name="resource_scope_object",
        ),
        CheckConstraint(
            "jsonb_typeof(argument_template) = 'object'",
            name="argument_template_object",
        ),
        CheckConstraint(
            "jsonb_typeof(allowed_input_fields) = 'array'",
            name="allowed_input_fields_array",
        ),
        CheckConstraint(
            "jsonb_typeof(allowed_output_fields) = 'array'",
            name="allowed_output_fields_array",
        ),
        CheckConstraint(
            "jsonb_typeof(completion_condition) = 'object' "
            "AND completion_condition <> '{}'::jsonb",
            name="completion_condition_object",
        ),
        CheckConstraint(
            "estimated_calls >= 1 AND estimated_calls <= 100",
            name="estimated_calls_bounds",
        ),
        CheckConstraint(
            "estimated_cost_units >= 0",
            name="estimated_cost_non_negative",
        ),
        CheckConstraint(
            "timeout_seconds >= 1 AND timeout_seconds <= 86400",
            name="timeout_seconds_bounds",
        ),
        Index("ix_plan_steps_plan_row_id", "plan_row_id"),
        Index("ix_plan_steps_company_request", "company_id", "request_id"),
        Index("ix_plan_steps_service_id", "service_id"),
        Index("ix_plan_steps_capability_id", "capability_id"),
        Index("ix_plan_steps_operation_id", "operation_id"),
    )


class PlanStepTask(Base):
    """Historical step-to-task binding.

    Each task belongs to at most one step and can never be unbound or moved;
    each step has at most one ``active`` binding at any time.
    """

    __tablename__ = "plan_step_tasks"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_plan_step_tasks_company_id_companies",
        ),
        nullable=False,
    )
    request_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_id: Mapped[str] = mapped_column(Text, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    step_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    step_id: Mapped[str] = mapped_column(Text, nullable=False)
    task_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_plan_step_tasks_task_id_tasks",
        ),
        nullable=False,
    )
    call_role: Mapped[str] = mapped_column(Text, nullable=False)
    binding_status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'active'")
    )
    replaces_binding_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    deactivation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    bound_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    deactivated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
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
        ForeignKeyConstraint(
            ["replaces_binding_id", "step_row_id"],
            ["plan_step_tasks.id", "plan_step_tasks.step_row_id"],
            ondelete="RESTRICT",
            name="fk_plan_step_tasks_replaces_same_step",
        ),
        UniqueConstraint("task_id", name="uq_plan_step_tasks_task_id"),
        UniqueConstraint("id", "step_row_id", name="uq_plan_step_tasks_id_step_row"),
        CheckConstraint(
            "call_role IN ('preview', 'primary_write', 'verify_readback', 'compensation')",
            name="call_role_allowed",
        ),
        CheckConstraint(
            "binding_status IN ('active', 'superseded', 'closed')",
            name="binding_status_allowed",
        ),
        CheckConstraint(
            "replaces_binding_id IS NULL OR replaces_binding_id <> id",
            name="replaces_not_self",
        ),
        CheckConstraint(
            "(binding_status = 'active' AND deactivation_reason IS NULL "
            "AND deactivated_at IS NULL) OR "
            "(binding_status IN ('superseded', 'closed') "
            "AND deactivation_reason IS NOT NULL "
            "AND length(trim(deactivation_reason)) > 0 "
            "AND deactivated_at IS NOT NULL)",
            name="deactivation_pairing",
        ),
        Index(
            "uq_plan_step_tasks_one_active_per_step",
            "step_row_id",
            unique=True,
            postgresql_where=text("binding_status = 'active'"),
        ),
        Index(
            "uq_plan_step_tasks_replaces_binding",
            "replaces_binding_id",
            unique=True,
            postgresql_where=text("replaces_binding_id IS NOT NULL"),
        ),
        Index("ix_plan_step_tasks_company_request", "company_id", "request_id"),
        Index("ix_plan_step_tasks_plan_step", "plan_id", "revision", "step_id"),
        Index("ix_plan_step_tasks_step_row_id", "step_row_id"),
    )


class PlanBudgetLedger(Base):
    """Append-only call budget ledger keyed by globally unique ``call_id``.

    Consumption accumulates across all plan revisions of a request and cannot
    be reset by creating a new revision.
    """

    __tablename__ = "plan_budget_ledger"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    call_id: Mapped[str] = mapped_column(Text, nullable=False)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_plan_budget_ledger_company_id_companies",
        ),
        nullable=False,
    )
    request_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_id: Mapped[str] = mapped_column(Text, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    step_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    step_id: Mapped[str] = mapped_column(Text, nullable=False)
    task_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_plan_budget_ledger_task_id_tasks",
        ),
        nullable=False,
    )
    call_role: Mapped[str] = mapped_column(Text, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    cost_units: Mapped[Decimal] = mapped_column(
        Numeric(precision=18, scale=6), nullable=False
    )
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_plan_budget_ledger_request_company",
        ),
        ForeignKeyConstraint(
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
        ForeignKeyConstraint(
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
        UniqueConstraint("call_id", name="uq_plan_budget_ledger_call_id"),
        CheckConstraint(f"call_id ~ '{_CALL_ID_PATTERN}'", name="call_id_format"),
        CheckConstraint(
            "call_role IN ('preview', 'primary_write', 'verify_readback', 'compensation')",
            name="call_role_allowed",
        ),
        CheckConstraint("attempt >= 1", name="attempt_positive"),
        CheckConstraint("cost_units >= 0", name="cost_units_non_negative"),
        Index("ix_plan_budget_ledger_request", "request_id"),
        Index("ix_plan_budget_ledger_plan_rev", "plan_id", "revision"),
        Index("ix_plan_budget_ledger_task", "task_id"),
        Index("ix_plan_budget_ledger_company_request", "company_id", "request_id"),
        Index("ix_plan_budget_ledger_step_row_id", "step_row_id"),
    )


__all__ = [
    *__all__,
    "PLAN_MAX_EXPANDED_STEPS",
    "PLAN_REVISION_STATES",
    "PLAN_STATUSES",
    "PLAN_STEP_BINDING_STATUSES",
    "PLAN_TERMINAL_STATUSES",
    "Plan",
    "PlanBudgetLedger",
    "PlanStep",
    "PlanStepTask",
]


# ---------------------------------------------------------------------------
# Phase 4 · P4-2 (Issue #200): immutable verified step output snapshots.
# Matches migration ``0027_step_outputs`` column-for-column,
# constraint-for-constraint, and index-for-index.
# ---------------------------------------------------------------------------

STEP_OUTPUT_DATA_CLASSIFICATIONS: frozenset[str] = frozenset(
    {"public", "internal", "confidential", "restricted"}
)

_TASK_ID_PATTERN = r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_VERIFIER_ID_PATTERN = r"^ver_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_RESULT_REF_PATTERN = r"^result_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"


class StepOutput(Base):
    """Immutable verified output snapshot issued after a plan step succeeds.

    Links organization, request, plan revision, step, active step-task binding,
    succeeded task, and one billed successful call in ``plan_budget_ledger``.
    Row-level DB triggers prevent ``UPDATE`` / ``DELETE`` and verify provenance,
    succeeded-call evidence, evidence references, classifications, and
    ``plan_steps.allowed_output_fields`` membership on ``INSERT``.
    """

    __tablename__ = "step_outputs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_step_outputs_company_id_companies",
        ),
        nullable=False,
    )
    request_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    step_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_id: Mapped[str] = mapped_column(Text, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    step_id: Mapped[str] = mapped_column(Text, nullable=False)
    task_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_step_outputs_task_id_tasks",
        ),
        nullable=False,
    )
    call_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey(
            "plan_budget_ledger.call_id",
            ondelete="RESTRICT",
            name="fk_step_outputs_call_id_ledger",
        ),
        nullable=False,
    )
    requester_principal_id: Mapped[str] = mapped_column(Text, nullable=False)
    plan_hash: Mapped[str] = mapped_column(Text, nullable=False)
    tool_contract_hash: Mapped[str] = mapped_column(Text, nullable=False)
    verifier_id: Mapped[str] = mapped_column(Text, nullable=False)
    verifier_version: Mapped[str] = mapped_column(Text, nullable=False)
    result_ref: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    output_schema: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    classifications: Mapped[dict[str, str]] = mapped_column(JSONB, nullable=False)
    values_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    output_hash: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_request_company",
        ),
        ForeignKeyConstraint(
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
        ForeignKeyConstraint(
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
        ForeignKeyConstraint(
            ["task_id"],
            ["plan_step_tasks.task_id"],
            ondelete="RESTRICT",
            name="fk_step_outputs_task_binding",
        ),
        UniqueConstraint("step_row_id", name="uq_step_outputs_step_row_id"),
        UniqueConstraint("task_id", name="uq_step_outputs_task_id"),
        UniqueConstraint("call_id", name="uq_step_outputs_call_id"),
        UniqueConstraint(
            "plan_id",
            "revision",
            "step_id",
            name="uq_step_outputs_plan_rev_step",
        ),
        CheckConstraint(f"plan_id ~ '{_PLAN_ID_PATTERN}'", name="plan_id_format"),
        CheckConstraint("revision >= 1", name="revision_positive"),
        CheckConstraint(f"step_id ~ '{_STEP_ID_PATTERN}'", name="step_id_format"),
        CheckConstraint(f"task_id ~ '{_TASK_ID_PATTERN}'", name="task_id_format"),
        CheckConstraint(f"call_id ~ '{_CALL_ID_PATTERN}'", name="call_id_format"),
        CheckConstraint(
            f"requester_principal_id ~ '{_REQUESTER_PRINCIPAL_PATTERN}'",
            name="requester_principal_format",
        ),
        CheckConstraint(f"plan_hash ~ '{_SHA256_PREFIXED}'", name="plan_hash_format"),
        CheckConstraint(
            f"tool_contract_hash ~ '{_SHA256_HEX}'",
            name="tool_contract_hash_format",
        ),
        CheckConstraint(
            f"verifier_id ~ '{_VERIFIER_ID_PATTERN}'",
            name="verifier_id_format",
        ),
        CheckConstraint(
            f"verifier_version ~ '{_SEMVER_PATTERN}'",
            name="verifier_version_format",
        ),
        CheckConstraint(
            f"result_ref ~ '{_RESULT_REF_PATTERN}'",
            name="result_ref_format",
        ),
        CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' "
            "AND jsonb_array_length(evidence_refs) >= 1 "
            "AND jsonb_array_length(evidence_refs) <= 100",
            name="evidence_refs_array",
        ),
        CheckConstraint(
            "jsonb_typeof(output_schema) = 'object' "
            "AND output_schema <> '{}'::jsonb",
            name="output_schema_object",
        ),
        CheckConstraint(
            "jsonb_typeof(classifications) = 'object'",
            name="classifications_object",
        ),
        CheckConstraint(
            "jsonb_typeof(values_json) = 'object'",
            name="values_json_object",
        ),
        CheckConstraint(
            f"output_hash ~ '{_SHA256_PREFIXED}'",
            name="output_hash_format",
        ),
        Index("ix_step_outputs_company_id", "company_id"),
        Index("ix_step_outputs_company_request", "company_id", "request_id"),
        Index("ix_step_outputs_plan_row_id", "plan_row_id"),
    )


__all__ = [
    *__all__,
    "STEP_OUTPUT_DATA_CLASSIFICATIONS",
    "StepOutput",
]


# ---------------------------------------------------------------------------
# Phase 4 · P4-3 (Issue #202): two-phase online resource authorization handoff.
# Matches migration ``0028_online_handoffs`` column-for-column,
# constraint-for-constraint, and index-for-index.
# ---------------------------------------------------------------------------

ONLINE_HANDOFF_ID_PREFIX = "hof_"
ONLINE_HANDOFF_STATUSES: frozenset[str] = frozenset(
    {"PENDING", "BOUND", "COMPLETED", "EXPIRED", "CANCELLED"}
)
ONLINE_HANDOFF_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"COMPLETED", "EXPIRED", "CANCELLED"}
)

_HANDOFF_ID_PATTERN = r"^hof_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_TOOL_NAME_PATTERN = r"^[a-z][a-z0-9_.-]{0,127}$"
_ONLINE_HANDOFF_STATUSES_SQL = (
    "'PENDING', 'BOUND', 'COMPLETED', 'EXPIRED', 'CANCELLED'"
)


class OnlineHandoff(Base):
    """Two-phase online resource authorization handoff (P4-3 / Issue #202).

    Records only digests and references (never raw ``plan_state``, upstream
    responses, or credentials):

    1. ``PENDING`` captures the frozen ``intent_hash`` and pre-binding
       ``expires_at``; ``preview_task_id`` and ``preview_call_id`` may start
       NULL, bind when preview is submitted, and ``preview_hash`` /
       ``preview_expires_at`` fill when preview returns.
    2. ``BOUND`` atomically binds the unique B2 write ``task_id``, original B2
       ``payload_hash``, and ``bound_at``; ``write_call_id`` and optional
       readback task/call ids attach while ``BOUND``.
    3. ``COMPLETED`` / ``EXPIRED`` / ``CANCELLED`` are immutable terminal
       states.  Closing on ``EXPIRED`` / ``CANCELLED`` only when genuinely
       free of in-flight calls and side effects is enforced by the app layer.

    At most one open (``PENDING`` or ``BOUND``) handoff may exist per write
    step (``step_row_id``).  Row-level DB triggers forbid deletion, enforce
    identity/organization/revision/role/operation provenance, unique task and
    call bindings, write-once fields, append-only ``evidence_refs``, and
    irreversible status transitions.  The three ``*_call_id`` foreign keys and
    the ledger exact-match trigger are ``DEFERRABLE INITIALLY DEFERRED`` so
    ``attach_read`` / ``authorize_call`` can pre-record call ids before PEP
    writes ``plan_budget_ledger`` in the same transaction; commit fails if any
    ledger row is missing or mismatched.
    """

    __tablename__ = "online_handoffs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    handoff_id: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'PENDING'")
    )
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_online_handoffs_company_id_companies",
        ),
        nullable=False,
    )
    request_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    step_row_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    preview_step_row_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "plan_steps.id",
            ondelete="RESTRICT",
            name="fk_online_handoffs_preview_step_row_id",
        ),
        nullable=False,
    )
    readback_step_row_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "plan_steps.id",
            ondelete="RESTRICT",
            name="fk_online_handoffs_readback_step_row_id",
        ),
        nullable=True,
    )
    employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_online_handoffs_employee_id_employees",
        ),
        nullable=False,
    )
    operation_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plan_id: Mapped[str] = mapped_column(Text, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    step_id: Mapped[str] = mapped_column(Text, nullable=False)
    requester_principal_id: Mapped[str] = mapped_column(Text, nullable=False)
    tool_name: Mapped[str] = mapped_column(Text, nullable=False)
    object_version: Mapped[str] = mapped_column(Text, nullable=False)
    intent_hash: Mapped[str] = mapped_column(Text, nullable=False)
    preview_task_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_online_handoffs_preview_task_id_tasks",
        ),
        nullable=True,
    )
    preview_call_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "plan_budget_ledger.call_id",
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
            name="fk_online_handoffs_preview_call_id_ledger",
        ),
        nullable=True,
    )
    preview_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    preview_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    task_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_online_handoffs_task_id_tasks",
        ),
        nullable=True,
    )
    payload_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    bound_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    write_call_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "plan_budget_ledger.call_id",
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
            name="fk_online_handoffs_write_call_id_ledger",
        ),
        nullable=True,
    )
    readback_task_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_online_handoffs_readback_task_id_tasks",
        ),
        nullable=True,
    )
    readback_call_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "plan_budget_ledger.call_id",
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
            name="fk_online_handoffs_readback_call_id_ledger",
        ),
        nullable=True,
    )
    evidence_refs: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    close_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_request_company",
        ),
        ForeignKeyConstraint(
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
        ForeignKeyConstraint(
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
        ForeignKeyConstraint(
            ["operation_id", "company_id"],
            ["business_operations.id", "business_operations.company_id"],
            ondelete="RESTRICT",
            name="fk_online_handoffs_operation_company",
        ),
        UniqueConstraint("handoff_id", name="uq_online_handoffs_handoff_id"),
        UniqueConstraint(
            "preview_task_id", name="uq_online_handoffs_preview_task_id"
        ),
        UniqueConstraint(
            "preview_call_id", name="uq_online_handoffs_preview_call_id"
        ),
        UniqueConstraint("task_id", name="uq_online_handoffs_task_id"),
        UniqueConstraint("write_call_id", name="uq_online_handoffs_write_call_id"),
        UniqueConstraint(
            "readback_task_id", name="uq_online_handoffs_readback_task_id"
        ),
        UniqueConstraint(
            "readback_call_id", name="uq_online_handoffs_readback_call_id"
        ),
        CheckConstraint(
            f"handoff_id ~ '{_HANDOFF_ID_PATTERN}'",
            name="handoff_id_format",
        ),
        CheckConstraint(
            f"status IN ({_ONLINE_HANDOFF_STATUSES_SQL})",
            name="status_allowed",
        ),
        CheckConstraint(f"plan_id ~ '{_PLAN_ID_PATTERN}'", name="plan_id_format"),
        CheckConstraint("revision >= 1", name="revision_positive"),
        CheckConstraint(f"step_id ~ '{_STEP_ID_PATTERN}'", name="step_id_format"),
        CheckConstraint(
            f"requester_principal_id ~ '{_PRINCIPAL_PERSON_PATTERN}'",
            name="requester_principal_format",
        ),
        CheckConstraint(
            f"tool_name ~ '{_TOOL_NAME_PATTERN}'",
            name="tool_name_format",
        ),
        CheckConstraint(
            "length(trim(object_version)) > 0 AND length(object_version) <= 255",
            name="object_version_bounds",
        ),
        CheckConstraint(
            f"intent_hash ~ '{_SHA256_PREFIXED}'",
            name="intent_hash_format",
        ),
        CheckConstraint(
            f"preview_call_id IS NULL OR preview_call_id ~ '{_CALL_ID_PATTERN}'",
            name="preview_call_id_format",
        ),
        CheckConstraint(
            f"preview_hash IS NULL OR preview_hash ~ '{_SHA256_PREFIXED}'",
            name="preview_hash_format",
        ),
        CheckConstraint(
            f"payload_hash IS NULL OR payload_hash ~ '{_SHA256_PREFIXED}'",
            name="payload_hash_format",
        ),
        CheckConstraint(
            f"write_call_id IS NULL OR write_call_id ~ '{_CALL_ID_PATTERN}'",
            name="write_call_id_format",
        ),
        CheckConstraint(
            f"readback_call_id IS NULL OR readback_call_id ~ '{_CALL_ID_PATTERN}'",
            name="readback_call_id_format",
        ),
        CheckConstraint(
            "close_reason IS NULL OR "
            "(length(trim(close_reason)) > 0 AND length(close_reason) <= 500)",
            name="close_reason_bounds",
        ),
        CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' "
            "AND jsonb_array_length(evidence_refs) <= 100",
            name="evidence_refs_array",
        ),
        CheckConstraint(
            "preview_step_row_id <> step_row_id "
            "AND (readback_step_row_id IS NULL OR "
            "(readback_step_row_id <> step_row_id "
            "AND readback_step_row_id <> preview_step_row_id))",
            name="distinct_steps",
        ),
        CheckConstraint(
            "(preview_task_id IS NULL OR task_id IS NULL OR preview_task_id <> task_id) "
            "AND (preview_task_id IS NULL OR readback_task_id IS NULL "
            "OR preview_task_id <> readback_task_id) "
            "AND (task_id IS NULL OR readback_task_id IS NULL "
            "OR task_id <> readback_task_id)",
            name="distinct_tasks",
        ),
        CheckConstraint(
            "(preview_call_id IS NULL OR write_call_id IS NULL "
            "OR preview_call_id <> write_call_id) "
            "AND (preview_call_id IS NULL OR readback_call_id IS NULL "
            "OR preview_call_id <> readback_call_id) "
            "AND (write_call_id IS NULL OR readback_call_id IS NULL "
            "OR write_call_id <> readback_call_id)",
            name="distinct_calls",
        ),
        CheckConstraint("expires_at > created_at", name="expires_after_created"),
        CheckConstraint(
            "preview_expires_at IS NULL OR preview_expires_at > created_at",
            name="preview_expires_after_created",
        ),
        CheckConstraint(
            "bound_at IS NULL OR bound_at >= created_at",
            name="bound_after_created",
        ),
        CheckConstraint(
            "completed_at IS NULL OR (bound_at IS NOT NULL AND completed_at >= bound_at)",
            name="completed_after_bound",
        ),
        CheckConstraint(
            "closed_at IS NULL OR completed_at IS NULL OR closed_at >= completed_at",
            name="closed_after_completed",
        ),
        CheckConstraint(
            "closed_at IS NULL OR closed_at >= created_at",
            name="closed_after_created",
        ),
        CheckConstraint(
            "(preview_call_id IS NULL OR preview_task_id IS NOT NULL) "
            "AND ((preview_hash IS NULL) = (preview_expires_at IS NULL)) "
            "AND (preview_hash IS NULL OR "
            "(preview_task_id IS NOT NULL AND preview_call_id IS NOT NULL))",
            name="preview_binding_coherence",
        ),
        CheckConstraint(
            "((task_id IS NULL) = (payload_hash IS NULL)) "
            "AND ((task_id IS NULL) = (bound_at IS NULL)) "
            "AND (write_call_id IS NULL OR task_id IS NOT NULL)",
            name="write_binding_coherence",
        ),
        CheckConstraint(
            "(readback_task_id IS NULL OR "
            "(readback_step_row_id IS NOT NULL AND task_id IS NOT NULL)) "
            "AND (readback_call_id IS NULL OR readback_task_id IS NOT NULL)",
            name="readback_binding_coherence",
        ),
        CheckConstraint(
            "status <> 'PENDING' OR ("
            "task_id IS NULL AND payload_hash IS NULL AND bound_at IS NULL "
            "AND write_call_id IS NULL AND readback_task_id IS NULL "
            "AND readback_call_id IS NULL AND completed_at IS NULL "
            "AND closed_at IS NULL AND close_reason IS NULL)",
            name="pending_state_fields",
        ),
        CheckConstraint(
            "status <> 'BOUND' OR ("
            "preview_task_id IS NOT NULL AND preview_call_id IS NOT NULL "
            "AND preview_hash IS NOT NULL AND preview_expires_at IS NOT NULL "
            "AND task_id IS NOT NULL AND payload_hash IS NOT NULL "
            "AND bound_at IS NOT NULL AND completed_at IS NULL "
            "AND closed_at IS NULL AND close_reason IS NULL)",
            name="bound_state_fields",
        ),
        CheckConstraint(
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
            name="completed_state_fields",
        ),
        CheckConstraint(
            "status NOT IN ('EXPIRED', 'CANCELLED') OR ("
            "completed_at IS NULL AND closed_at IS NOT NULL "
            "AND close_reason IS NOT NULL AND length(trim(close_reason)) > 0)",
            name="closed_state_fields",
        ),
        Index(
            "uq_online_handoffs_one_open_per_step",
            "step_row_id",
            unique=True,
            postgresql_where=text("status IN ('PENDING', 'BOUND')"),
        ),
        Index("ix_online_handoffs_company_status", "company_id", "status"),
        Index("ix_online_handoffs_company_request", "company_id", "request_id"),
        Index("ix_online_handoffs_plan_row_id", "plan_row_id"),
        Index("ix_online_handoffs_employee_status", "employee_id", "status"),
        Index("ix_online_handoffs_operation_id", "operation_id"),
        Index("ix_online_handoffs_preview_step_row_id", "preview_step_row_id"),
        Index(
            "ix_online_handoffs_readback_step_row_id",
            "readback_step_row_id",
            postgresql_where=text("readback_step_row_id IS NOT NULL"),
        ),
        Index(
            "ix_online_handoffs_expires_at",
            "expires_at",
            postgresql_where=text("status = 'PENDING'"),
        ),
    )


__all__ = [
    *__all__,
    "ONLINE_HANDOFF_ID_PREFIX",
    "ONLINE_HANDOFF_STATUSES",
    "ONLINE_HANDOFF_TERMINAL_STATUSES",
    "OnlineHandoff",
]


# ---------------------------------------------------------------------------
# One-time read handoff (#229)
# ---------------------------------------------------------------------------

_READ_HANDOFF_STATUSES_SQL = (
    "'PENDING', 'CLAIMED', 'COMPLETED', 'FAILED', 'EXPIRED', 'CANCELLED'"
)


class NextcloudReadHandoff(Base):
    """One read request, consumed at most once.  Matches migration 0030.

    ``arguments`` is the exact upstream call, cleared once the row leaves
    PENDING, and ``result`` the redacted projection.  Full content and credentials are never stored here.
    """

    __tablename__ = "nextcloud_read_handoffs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    handoff_id: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'PENDING'")
    )
    company_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    request_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_employee_id_employees",
        ),
        nullable=False,
    )
    requester_principal_id: Mapped[str] = mapped_column(Text, nullable=False)
    capability_row_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "dispatch_capabilities.id",
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_capability",
        ),
        nullable=False,
    )
    tool_contract_id: Mapped[str] = mapped_column(Text, nullable=False)
    tool_contract_version: Mapped[str] = mapped_column(Text, nullable=False)
    hub_tool_name: Mapped[str] = mapped_column(Text, nullable=False)
    upstream_tool_name: Mapped[str] = mapped_column(Text, nullable=False)
    mapping_version: Mapped[str] = mapped_column(Text, nullable=False)
    arguments: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    task_id: Mapped[str | None] = mapped_column(
        Text,
        ForeignKey(
            "tasks.task_id",
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_task_id_tasks",
        ),
        nullable=True,
    )
    result: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    reason_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    claimed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    settled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Set at claim, write-once. Internal evidence: never put in views or logs.
    read_binding_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "employee_channel_bindings.id",
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_read_binding",
        ),
        nullable=True,
    )
    read_binding_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    read_binding_digest: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        ForeignKeyConstraint(
            ["request_id", "company_id"],
            ["requests.id", "requests.company_id"],
            ondelete="RESTRICT",
            name="fk_nextcloud_read_handoffs_request_company",
        ),
        UniqueConstraint("handoff_id", name="uq_nextcloud_read_handoffs_handoff_id"),
        UniqueConstraint("task_id", name="uq_nextcloud_read_handoffs_task_id"),
        CheckConstraint(
            "(claimed_at IS NULL) = (read_binding_id IS NULL) "
            "AND (claimed_at IS NULL) = (read_binding_verified_at IS NULL) "
            "AND (claimed_at IS NULL) = (read_binding_digest IS NULL)",
            name="read_binding_recorded",
        ),
        CheckConstraint(
            "read_binding_digest IS NULL OR read_binding_digest ~ '^[0-9a-f]{64}$'",
            name="read_binding_digest_format",
        ),
        CheckConstraint(
            "handoff_id ~ '^rdh_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$'",
            name="handoff_id_format",
        ),
        CheckConstraint(
            f"status IN ({_READ_HANDOFF_STATUSES_SQL})", name="status_allowed"
        ),
        CheckConstraint("jsonb_typeof(arguments) = 'object'", name="arguments_object"),
        CheckConstraint(
            "status = 'PENDING' OR arguments = '{}'::jsonb",
            name="arguments_temporary",
        ),
        CheckConstraint(
            "result IS NULL OR (jsonb_typeof(result) = 'object' "
            "AND octet_length(result::text) <= 16384)",
            name="result_bounds",
        ),
        CheckConstraint(
            "reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{0,63}$'",
            name="reason_code_format",
        ),
        CheckConstraint("expires_at > created_at", name="expires_after_created"),
        CheckConstraint(
            "(status <> 'PENDING' OR claimed_at IS NULL) "
            "AND (status NOT IN ('CLAIMED', 'COMPLETED', 'FAILED') "
            "OR claimed_at IS NOT NULL) "
            "AND ((status IN ('PENDING', 'CLAIMED')) = (settled_at IS NULL))",
            name="state_times",
        ),
        CheckConstraint(
            "(status = 'COMPLETED' OR result IS NULL) "
            "AND (status <> 'COMPLETED' OR task_id IS NOT NULL) "
            "AND (status IN ('COMPLETED', 'FAILED') OR task_id IS NULL) "
            "AND (status <> 'FAILED' OR reason_code IS NOT NULL)",
            name="state_outcome",
        ),
        Index(
            "uq_nextcloud_read_handoffs_one_open_per_request",
            "request_id",
            unique=True,
            postgresql_where=text("status IN ('PENDING', 'CLAIMED')"),
        ),
        Index("ix_nextcloud_read_handoffs_company_request", "company_id", "request_id"),
    )


__all__ = [*__all__, "NextcloudReadHandoff"]


# ---------------------------------------------------------------------------
# Authorized read deliveries (#245)
# ---------------------------------------------------------------------------

DELIVERY_PAYLOAD_KINDS: frozenset[str] = frozenset(
    {"files_list", "files_search", "files_read"}
)
DELIVERY_STATUSES: frozenset[str] = frozenset(
    {"AVAILABLE", "EXPIRED", "PURGED", "DECLINED", "REFUSED"}
)
DECLINED_REASON_CODE = "user_declined"
REFUSED_REASON_CODES: tuple[str, ...] = (
    "unsupported_content_shape",
    "invalid_metadata_json",
    "unsupported_mime",
    "unsupported_extension",
    "path_mismatch",
    "invalid_path",
    "text_layer_missing",
    "text_invalid_control",
    "invalid_string_value",
    "invalid_item_shape",
    "file_too_large",
    "text_too_large",
    "payload_too_large",
)

_DELIVERY_REFUSED_REASONS_SQL = ", ".join(
    f"'{code}'" for code in REFUSED_REASON_CODES
)


class NextcloudReadDelivery(Base):
    """User-confirmed or refused delivery record for one read handoff (#245).

    Matches migration ``0031_nextcloud_read_deliveries`` column-for-column,
    constraint-for-constraint and index-for-index.
    """

    __tablename__ = "nextcloud_read_deliveries"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    handoff_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey(
            "nextcloud_read_handoffs.handoff_id",
            ondelete="RESTRICT",
            name="fk_nextcloud_read_deliveries_handoff_id",
        ),
        nullable=False,
    )
    payload_kind: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    reason_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    purged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        UniqueConstraint(
            "handoff_id", name="uq_nextcloud_read_deliveries_handoff_id"
        ),
        CheckConstraint(
            "payload_kind IN ('files_list', 'files_search', 'files_read')",
            name="payload_kind_allowed",
        ),
        CheckConstraint(
            "status IN ('AVAILABLE', 'EXPIRED', 'PURGED', 'DECLINED', 'REFUSED')",
            name="status_allowed",
        ),
        CheckConstraint(
            "reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{0,63}$'",
            name="reason_code_format",
        ),
        CheckConstraint(
            "content_bytes >= 0 AND content_bytes <= 65536",
            name="content_bytes_bounds",
        ),
        CheckConstraint(
            "(status = 'AVAILABLE' "
            "AND payload IS NOT NULL "
            "AND jsonb_typeof(payload) = 'object' "
            "AND octet_length(payload::text) <= 81920 "
            "AND content_bytes >= 1 "
            "AND content_bytes <= 65536 "
            "AND expires_at IS NOT NULL "
            "AND expires_at > created_at "
            "AND expires_at <= created_at + INTERVAL '300 seconds' "
            "AND purged_at IS NULL "
            "AND reason_code IS NULL) "
            "OR (status IN ('EXPIRED', 'PURGED') "
            "AND payload IS NULL "
            "AND content_bytes >= 1 "
            "AND content_bytes <= 65536 "
            "AND expires_at IS NOT NULL "
            "AND expires_at > created_at "
            "AND expires_at <= created_at + INTERVAL '300 seconds' "
            "AND purged_at IS NOT NULL "
            "AND purged_at >= created_at "
            "AND reason_code IS NULL) "
            "OR (status = 'DECLINED' "
            "AND payload IS NULL "
            "AND content_bytes = 0 "
            "AND expires_at IS NULL "
            "AND purged_at IS NULL "
            "AND reason_code IS NOT NULL "
            "AND reason_code = 'user_declined') "
            "OR (status = 'REFUSED' "
            "AND payload IS NULL "
            "AND content_bytes = 0 "
            "AND expires_at IS NULL "
            "AND purged_at IS NULL "
            "AND reason_code IS NOT NULL "
            f"AND reason_code IN ({_DELIVERY_REFUSED_REASONS_SQL}))",
            name="state_shape",
        ),
        Index(
            "ix_nextcloud_read_deliveries_available_expires_at",
            "expires_at",
            postgresql_where=text("status = 'AVAILABLE'"),
        ),
    )


__all__ = [
    *__all__,
    "DECLINED_REASON_CODE",
    "DELIVERY_PAYLOAD_KINDS",
    "DELIVERY_STATUSES",
    "REFUSED_REASON_CODES",
    "NextcloudReadDelivery",
]


# ---------------------------------------------------------------------------
# Upstream OAuth connections & direct-read outcome ledger (#245 / 0032)
# ---------------------------------------------------------------------------

UPSTREAM_OAUTH_SERVICE_KEYS: frozenset[str] = frozenset({"nextcloud"})
UPSTREAM_OAUTH_CONNECTION_STATUSES: frozenset[str] = frozenset(
    {"ACTIVE", "REFRESH_UNCERTAIN", "REVOKED", "EXPIRED"}
)
UPSTREAM_OAUTH_REVOKED_REASONS: tuple[str, ...] = (
    "user_revoked",
    "member_deactivated",
    "member_removed",
    "channel_binding_revoked",
    "channel_binding_changed",
    "replaced_by_new_connection",
    "upstream_refresh_rejected",
    "upstream_token_rejected_after_refresh",
    "refresh_outcome_uncertain",
    "refresh_abandoned",
    "config_or_identity_drift",
    "connection_expired",
    "refresh_token_expired",
)
UPSTREAM_OAUTH_CONNECT_HANDOFF_STATUSES: frozenset[str] = frozenset(
    {"PENDING", "COMPLETED", "EXPIRED", "FAILED"}
)
DIRECT_READ_OUTCOME_STATUSES: frozenset[str] = frozenset(
    {"RELEASE_COMMITTED", "REFUSED", "OUTCOME_UNKNOWN"}
)
DIRECT_READ_POST_EXEC_REFUSED_REASONS: tuple[str, ...] = (
    "connection_revoked",
    "connection_expired",
    "direct_read_not_eligible",
    "capability_not_granted",
    "identity_unverified",
    "authorization_revoked_before_delivery",
)
DIRECT_READ_REFUSED_REASON_CODES: tuple[str, ...] = (
    *REFUSED_REASON_CODES,
    *DIRECT_READ_POST_EXEC_REFUSED_REASONS,
)
DIRECT_READ_OUTCOME_UNKNOWN_REASONS: frozenset[str] = frozenset(
    {"read_interrupted_timeout", "read_interrupted_after_cancel"}
)

_UPSTREAM_OAUTH_REVOKED_REASONS_SQL = ", ".join(
    f"'{code}'" for code in UPSTREAM_OAUTH_REVOKED_REASONS
)
_DIRECT_READ_REFUSED_REASONS_SQL = ", ".join(
    f"'{code}'" for code in DIRECT_READ_REFUSED_REASON_CODES
)


class UpstreamOAuthConnection(Base):
    """Encrypted per-user upstream OAuth connection (matches migration 0032)."""

    __tablename__ = "upstream_oauth_connections"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    connection_id: Mapped[str] = mapped_column(Text, nullable=False)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connections_company_id",
        ),
        nullable=False,
    )
    employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connections_employee_id",
        ),
        nullable=False,
    )
    service_key: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    binding_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "employee_channel_bindings.id",
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connections_binding_id",
        ),
        nullable=False,
    )
    binding_verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    external_user_digest: Mapped[str] = mapped_column(Text, nullable=False)
    upstream_origin: Mapped[str] = mapped_column(Text, nullable=False)
    client_id_hash: Mapped[str] = mapped_column(Text, nullable=False)
    granted_scope: Mapped[str] = mapped_column(Text, nullable=False)
    key_version: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("1")
    )
    rotation_version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    refresh_seq: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    access_token_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    refresh_token_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    access_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    refresh_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    refresh_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    authorized_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    authorized_until: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_refreshed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    __table_args__ = (
        UniqueConstraint(
            "connection_id",
            name="uq_upstream_oauth_connections_connection_id",
        ),
        UniqueConstraint(
            "connection_id",
            "company_id",
            "employee_id",
            "service_key",
            name="uq_upstream_oauth_connections_subject",
        ),
        CheckConstraint(
            "connection_id ~ '^uoc_[0-9a-f]{32}$'",
            name="connection_id_format",
        ),
        CheckConstraint(
            "service_key = 'nextcloud'",
            name="service_key_allowed",
        ),
        CheckConstraint(
            "status IN ('ACTIVE', 'REFRESH_UNCERTAIN', 'REVOKED', 'EXPIRED')",
            name="status_allowed",
        ),
        CheckConstraint(
            "external_user_digest ~ '^[0-9a-f]{64}$'",
            name="external_user_digest_format",
        ),
        CheckConstraint(
            "upstream_origin ~ '^https://'",
            name="upstream_origin_https",
        ),
        CheckConstraint(
            "client_id_hash ~ '^[0-9a-f]{64}$'",
            name="client_id_hash_format",
        ),
        CheckConstraint(
            "btrim(granted_scope) <> ''",
            name="granted_scope_nonempty",
        ),
        CheckConstraint("key_version >= 1", name="key_version_positive"),
        CheckConstraint("rotation_version >= 1", name="rotation_version_positive"),
        CheckConstraint("refresh_seq >= 0", name="refresh_seq_nonnegative"),
        CheckConstraint(
            "access_expires_at > authorized_at",
            name="access_expiry_after_auth",
        ),
        CheckConstraint(
            "refresh_expires_at > authorized_at",
            name="refresh_expiry_after_auth",
        ),
        CheckConstraint(
            "authorized_until > authorized_at "
            "AND authorized_until <= authorized_at + INTERVAL '90 days'",
            name="authorized_until_bounds",
        ),
        CheckConstraint(
            f"revoked_reason IS NULL OR revoked_reason IN ({_UPSTREAM_OAUTH_REVOKED_REASONS_SQL})",
            name="revoked_reason_allowed",
        ),
        CheckConstraint(
            "(status = 'ACTIVE' "
            "AND access_token_enc IS NOT NULL AND octet_length(access_token_enc) >= 29 "
            "AND refresh_token_enc IS NOT NULL AND octet_length(refresh_token_enc) >= 29 "
            "AND refresh_started_at IS NULL "
            "AND revoked_at IS NULL "
            "AND revoked_reason IS NULL) "
            "OR (status = 'REFRESH_UNCERTAIN' "
            "AND access_token_enc IS NULL "
            "AND refresh_token_enc IS NULL "
            "AND refresh_started_at IS NOT NULL "
            "AND revoked_at IS NULL "
            "AND revoked_reason IS NULL) "
            "OR (status IN ('REVOKED', 'EXPIRED') "
            "AND access_token_enc IS NULL "
            "AND refresh_token_enc IS NULL "
            "AND refresh_started_at IS NULL "
            "AND revoked_at IS NOT NULL "
            "AND revoked_at >= authorized_at "
            "AND revoked_reason IS NOT NULL)",
            name="state_shape",
        ),
        Index(
            "uq_upstream_oauth_connections_live_one",
            "company_id",
            "employee_id",
            "service_key",
            unique=True,
            postgresql_where=text("status IN ('ACTIVE', 'REFRESH_UNCERTAIN')"),
        ),
        Index(
            "ix_upstream_oauth_connections_maintenance",
            "status",
            "authorized_until",
            "refresh_expires_at",
            "refresh_started_at",
        ),
    )


class UpstreamOAuthConnectHandoff(Base):
    """One-time browser OAuth connection handoff (matches migration 0032)."""

    __tablename__ = "upstream_oauth_connect_handoffs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    handoff_id: Mapped[str] = mapped_column(Text, nullable=False)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_company_id",
        ),
        nullable=False,
    )
    employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_employee_id",
        ),
        nullable=False,
    )
    requester_principal_id: Mapped[str] = mapped_column(Text, nullable=False)
    service_key: Mapped[str] = mapped_column(Text, nullable=False)
    source_token_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "hub_tokens.token_id",
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_source_token_id",
        ),
        nullable=True,
    )
    source_channel_binding_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "employee_channel_bindings.id",
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_source_channel_binding_id",
        ),
        nullable=True,
    )
    binding_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "employee_channel_bindings.id",
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_binding_id",
        ),
        nullable=False,
    )
    binding_verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    status: Mapped[str] = mapped_column(Text, nullable=False)
    connection_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    reason_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    settled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["connection_id", "company_id", "employee_id", "service_key"],
            [
                "upstream_oauth_connections.connection_id",
                "upstream_oauth_connections.company_id",
                "upstream_oauth_connections.employee_id",
                "upstream_oauth_connections.service_key",
            ],
            ondelete="RESTRICT",
            name="fk_upstream_oauth_connect_handoffs_connection_subject",
        ),
        UniqueConstraint(
            "handoff_id",
            name="uq_upstream_oauth_connect_handoffs_handoff_id",
        ),
        CheckConstraint(
            "handoff_id ~ '^ncc_[0-9a-f]{32}$'",
            name="handoff_id_format",
        ),
        CheckConstraint(
            "btrim(requester_principal_id) <> ''",
            name="requester_nonempty",
        ),
        CheckConstraint("service_key = 'nextcloud'", name="service_key_allowed"),
        CheckConstraint(
            "num_nonnulls(source_token_id, source_channel_binding_id) = 1",
            name="source_xor",
        ),
        CheckConstraint(
            "status IN ('PENDING', 'COMPLETED', 'EXPIRED', 'FAILED')",
            name="status_allowed",
        ),
        CheckConstraint(
            "reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{2,63}$'",
            name="reason_code_format",
        ),
        CheckConstraint(
            "expires_at > created_at "
            "AND expires_at <= created_at + INTERVAL '15 minutes'",
            name="expires_bounds",
        ),
        CheckConstraint(
            "(status = 'PENDING' "
            "AND connection_id IS NULL "
            "AND reason_code IS NULL "
            "AND settled_at IS NULL) "
            "OR (status = 'COMPLETED' "
            "AND connection_id IS NOT NULL "
            "AND reason_code IS NULL "
            "AND settled_at IS NOT NULL) "
            "OR (status IN ('EXPIRED', 'FAILED') "
            "AND connection_id IS NULL "
            "AND reason_code IS NOT NULL "
            "AND settled_at IS NOT NULL)",
            name="state_shape",
        ),
        Index(
            "ix_upstream_oauth_connect_handoffs_reuse",
            "company_id",
            "employee_id",
            "service_key",
            "status",
            "expires_at",
        ),
        Index(
            "ix_upstream_oauth_connect_handoffs_pending_expiry",
            "status",
            "expires_at",
            postgresql_where=text("status = 'PENDING'"),
        ),
    )


class NextcloudDirectReadOutcome(Base):
    """Append-only zero-body direct-read outcome ledger (matches migration 0032)."""

    __tablename__ = "nextcloud_direct_read_outcomes"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    handoff_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey(
            "nextcloud_read_handoffs.handoff_id",
            ondelete="RESTRICT",
            name="fk_nextcloud_direct_read_outcomes_handoff_id",
        ),
        nullable=False,
    )
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_nextcloud_direct_read_outcomes_company_id",
        ),
        nullable=False,
    )
    employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_nextcloud_direct_read_outcomes_employee_id",
        ),
        nullable=False,
    )
    service_key: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'nextcloud'")
    )
    connection_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome_status: Mapped[str] = mapped_column(Text, nullable=False)
    payload_kind: Mapped[str] = mapped_column(Text, nullable=False)
    reason_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["connection_id", "company_id", "employee_id", "service_key"],
            [
                "upstream_oauth_connections.connection_id",
                "upstream_oauth_connections.company_id",
                "upstream_oauth_connections.employee_id",
                "upstream_oauth_connections.service_key",
            ],
            ondelete="RESTRICT",
            name="fk_nextcloud_direct_read_outcomes_connection_subject",
        ),
        UniqueConstraint(
            "handoff_id",
            name="uq_nextcloud_direct_read_outcomes_handoff_id",
        ),
        CheckConstraint("service_key = 'nextcloud'", name="service_key_allowed"),
        CheckConstraint(
            "outcome_status IN ('RELEASE_COMMITTED', 'REFUSED', 'OUTCOME_UNKNOWN')",
            name="outcome_status_allowed",
        ),
        CheckConstraint(
            "payload_kind IN ('files_list', 'files_search', 'files_read')",
            name="payload_kind_allowed",
        ),
        CheckConstraint(
            "reason_code IS NULL OR reason_code ~ '^[a-z][a-z0-9_]{2,63}$'",
            name="reason_code_format",
        ),
        CheckConstraint(
            "content_bytes IS NULL OR (content_bytes >= 0 AND content_bytes <= 65536)",
            name="content_bytes_bounds",
        ),
        CheckConstraint(
            "(outcome_status = 'RELEASE_COMMITTED' "
            "AND connection_id IS NOT NULL "
            "AND payload_kind IS NOT NULL "
            "AND content_bytes IS NOT NULL "
            "AND content_bytes >= 0 "
            "AND content_bytes <= 65536 "
            "AND reason_code IS NULL) "
            "OR (outcome_status = 'REFUSED' "
            "AND connection_id IS NOT NULL "
            "AND payload_kind IS NOT NULL "
            "AND content_bytes IS NULL "
            "AND reason_code IS NOT NULL "
            f"AND reason_code IN ({_DIRECT_READ_REFUSED_REASONS_SQL})) "
            "OR (outcome_status = 'OUTCOME_UNKNOWN' "
            "AND connection_id IS NULL "
            "AND payload_kind IS NOT NULL "
            "AND content_bytes IS NULL "
            "AND reason_code IS NOT NULL)",
            name="state_shape",
        ),
    )


__all__ = [
    *__all__,
    "DIRECT_READ_OUTCOME_STATUSES",
    "DIRECT_READ_OUTCOME_UNKNOWN_REASONS",
    "DIRECT_READ_POST_EXEC_REFUSED_REASONS",
    "DIRECT_READ_REFUSED_REASON_CODES",
    "UPSTREAM_OAUTH_CONNECT_HANDOFF_STATUSES",
    "UPSTREAM_OAUTH_CONNECTION_STATUSES",
    "UPSTREAM_OAUTH_REVOKED_REASONS",
    "UPSTREAM_OAUTH_SERVICE_KEYS",
    "NextcloudDirectReadOutcome",
    "UpstreamOAuthConnectHandoff",
    "UpstreamOAuthConnection",
]
