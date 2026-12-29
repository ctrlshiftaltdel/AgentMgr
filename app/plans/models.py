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
