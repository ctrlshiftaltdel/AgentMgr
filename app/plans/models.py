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
    "KEY_ORIGINS",
    "RELATION_KINDS",
    "REQUEST_STATUSES",
    "BusinessOperation",
    "BusinessOperationTask",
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

_REQUEST_ID_PATTERN = r"^req_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_OPERATION_ID_PATTERN = r"^op_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$"
_SOURCE_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
_DOMAIN_PATTERN = r"^[a-z][a-z0-9_.-]{0,63}$"
_ACTION_PATTERN = r"^[a-z][a-z0-9_.-]{0,127}$"
_SHA256_HEX = r"^[a-f0-9]{64}$"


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
