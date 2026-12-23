"""ORM models for the pluggable dispatch service catalog.

Two levels share one lifecycle state machine:

* ``dispatch_services`` -- service modules (natural key ``service_key``);
* ``dispatch_capabilities`` -- capabilities of a service module
  (``(service_id, tool_contract_id, tool_contract_version)``).

Applicable companies are explicit associations (``dispatch_service_companies``
and ``dispatch_capability_companies``); there is no implicit "all companies"
scope.  Every foreign key uses ``ON DELETE RESTRICT``.  The migration installs
triggers rejecting row DELETE on the two catalog main tables
(``dispatch_services`` / ``dispatch_capabilities``), so historical contracts
and hashes are retained permanently for reconciliation; the applicable-company
association rows are intentionally replaceable only through the audited
``set_*_applicable_companies`` operations.

Phase 1 accepts controlled network transports only; ``mcp_stdio`` (subprocess
MCP) is intentionally absent from the transport / driver CHECK lists until its
isolation requirements are evaluated separately.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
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
import app.identity.models  # noqa: F401
from app.db.base import Base
from app.db.models.organization import TimestampMixin
from app.governance.policies import RISK_LEVELS

__all__ = [
    "DispatchCapability",
    "DispatchCapabilityCompany",
    "DispatchService",
    "DispatchServiceCompany",
]

_SEMVER_PATTERN = r"^[0-9]+\.[0-9]+\.[0-9]+$"
_SERVICE_KEY_PATTERN = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
_SHA256_HEX_PATTERN = r"^[a-f0-9]{64}$"
_RISK_LEVELS_SQL = ", ".join(f"'{level}'" for level in sorted(RISK_LEVELS))
_TRANSPORT_SQL = "'https', 'http', 'mcp_streamable_http'"
_AUTH_SQL = (
    "'none', 'oauth2_client_credentials', 'oauth2_authorization_code', "
    "'api_key_header', 'signed_request'"
)
_DRIVER_SQL = "'http_template', 'mcp_streamable_http'"
_CONFIRMATION_SQL = "'none', 'confirm', 'approve'"


class DispatchService(TimestampMixin, Base):
    """A pluggable service module declaration and its lifecycle state."""

    __tablename__ = "dispatch_services"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    service_key: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str | None] = mapped_column(Text, nullable=True)
    transport_protocol: Mapped[str | None] = mapped_column(Text, nullable=True)
    endpoint_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    oauth_discovery_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    callback_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    webhook_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    auth_mode: Mapped[str | None] = mapped_column(Text, nullable=True)
    driver_kind: Mapped[str | None] = mapped_column(Text, nullable=True)
    egress_policy: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    declaration: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    lifecycle_status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'REGISTERED'")
    )
    suspension_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    contract_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    contract_hash_algorithm: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'sha256'")
    )
    canonicalization_version: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'dispatch-contract-v1'")
    )
    observed_contract_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    approver_employee_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_dispatch_services_approver_employee_id_employees",
        ),
        nullable=True,
    )
    approved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    approved_contract_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    suspended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    removed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        UniqueConstraint(
            "service_key", name="uq_dispatch_services_service_key"
        ),
        CheckConstraint(
            f"service_key ~ '{_SERVICE_KEY_PATTERN}'",
            name="service_key_format",
        ),
        CheckConstraint(
            "lifecycle_status IN "
            "('REGISTERED', 'VERIFIED', 'PUBLISHED', 'SUSPENDED', 'REMOVED')",
            name="lifecycle_status_allowed",
        ),
        CheckConstraint(
            f"transport_protocol IS NULL OR transport_protocol IN ({_TRANSPORT_SQL})",
            name="transport_protocol_allowed",
        ),
        CheckConstraint(
            f"auth_mode IS NULL OR auth_mode IN ({_AUTH_SQL})",
            name="auth_mode_allowed",
        ),
        CheckConstraint(
            f"driver_kind IS NULL OR driver_kind IN ({_DRIVER_SQL})",
            name="driver_kind_allowed",
        ),
        CheckConstraint(
            f"contract_hash IS NULL OR contract_hash ~ '{_SHA256_HEX_PATTERN}'",
            name="contract_hash_format",
        ),
        CheckConstraint(
            "observed_contract_hash IS NULL OR "
            f"observed_contract_hash ~ '{_SHA256_HEX_PATTERN}'",
            name="observed_contract_hash_format",
        ),
        CheckConstraint(
            "approved_contract_hash IS NULL OR "
            f"approved_contract_hash ~ '{_SHA256_HEX_PATTERN}'",
            name="approved_contract_hash_format",
        ),
        CheckConstraint(
            "lifecycle_status <> 'SUSPENDED' OR suspension_reason IS NOT NULL",
            name="suspension_reason_required",
        ),
        CheckConstraint(
            "lifecycle_status = 'SUSPENDED' OR suspension_reason IS NULL",
            name="suspension_reason_only_when_suspended",
        ),
        CheckConstraint(
            "lifecycle_status <> 'SUSPENDED' OR suspended_at IS NOT NULL",
            name="suspended_at_required",
        ),
        CheckConstraint(
            "lifecycle_status NOT IN ('VERIFIED', 'PUBLISHED', 'SUSPENDED') OR "
            "(name IS NOT NULL AND transport_protocol IS NOT NULL AND "
            "endpoint_url IS NOT NULL AND auth_mode IS NOT NULL AND "
            "driver_kind IS NOT NULL AND egress_policy IS NOT NULL AND "
            "contract_hash IS NOT NULL AND verified_at IS NOT NULL)",
            name="verified_fields_required",
        ),
        CheckConstraint(
            "lifecycle_status NOT IN ('PUBLISHED', 'SUSPENDED') OR "
            "(approver_employee_id IS NOT NULL AND approved_at IS NOT NULL AND "
            "approved_contract_hash IS NOT NULL AND "
            "approved_contract_hash = contract_hash AND published_at IS NOT NULL)",
            name="published_fields_required",
        ),
        CheckConstraint(
            "lifecycle_status <> 'REMOVED' OR removed_at IS NOT NULL",
            name="removed_at_required",
        ),
        Index("ix_dispatch_services_lifecycle_status", "lifecycle_status"),
    )


class DispatchServiceCompany(Base):
    """Explicit applicable-company association for a service module."""

    __tablename__ = "dispatch_service_companies"

    service_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "dispatch_services.id",
            ondelete="RESTRICT",
            name="fk_dispatch_service_companies_service_id_dispatch_services",
        ),
        primary_key=True,
    )
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_dispatch_service_companies_company_id_companies",
        ),
        primary_key=True,
    )

    __table_args__ = (
        Index("ix_dispatch_service_companies_company_id", "company_id"),
    )


class DispatchCapability(TimestampMixin, Base):
    """A capability declaration, its locked contract hash and lifecycle."""

    __tablename__ = "dispatch_capabilities"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    service_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "dispatch_services.id",
            ondelete="RESTRICT",
            name="fk_dispatch_capabilities_service_id_dispatch_services",
        ),
        nullable=False,
    )
    tool_contract_id: Mapped[str] = mapped_column(Text, nullable=False)
    tool_contract_version: Mapped[str] = mapped_column(Text, nullable=False)
    declaration: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    risk_level: Mapped[str | None] = mapped_column(Text, nullable=True)
    required_permissions: Mapped[list[str] | None] = mapped_column(
        JSONB, nullable=True
    )
    confirmation_policy: Mapped[str | None] = mapped_column(Text, nullable=True)
    timeout_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    budget: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    hooks: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    compensation: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    direct_bypass_risk: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )
    tool_contract_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    contract_hash_algorithm: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'sha256'")
    )
    canonicalization_version: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'dispatch-contract-v1'")
    )
    lifecycle_status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'REGISTERED'")
    )
    suspension_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_contract_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    approver_employee_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey(
            "employees.id",
            ondelete="RESTRICT",
            name="fk_dispatch_capabilities_approver_employee_id_employees",
        ),
        nullable=True,
    )
    approved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    approved_contract_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    suspended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    removed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        UniqueConstraint(
            "service_id",
            "tool_contract_id",
            "tool_contract_version",
            name="uq_dispatch_capabilities_service_tool_version",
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
            "lifecycle_status IN "
            "('REGISTERED', 'VERIFIED', 'PUBLISHED', 'SUSPENDED', 'REMOVED')",
            name="lifecycle_status_allowed",
        ),
        CheckConstraint(
            f"risk_level IS NULL OR risk_level IN ({_RISK_LEVELS_SQL})",
            name="risk_level_allowed",
        ),
        CheckConstraint(
            "confirmation_policy IS NULL OR "
            f"confirmation_policy IN ({_CONFIRMATION_SQL})",
            name="confirmation_policy_allowed",
        ),
        CheckConstraint(
            "timeout_seconds IS NULL OR timeout_seconds > 0",
            name="timeout_seconds_positive",
        ),
        CheckConstraint(
            f"tool_contract_hash IS NULL OR tool_contract_hash ~ '{_SHA256_HEX_PATTERN}'",
            name="tool_contract_hash_format",
        ),
        CheckConstraint(
            "observed_contract_hash IS NULL OR "
            f"observed_contract_hash ~ '{_SHA256_HEX_PATTERN}'",
            name="observed_contract_hash_format",
        ),
        CheckConstraint(
            "approved_contract_hash IS NULL OR "
            f"approved_contract_hash ~ '{_SHA256_HEX_PATTERN}'",
            name="approved_contract_hash_format",
        ),
        CheckConstraint(
            "lifecycle_status <> 'SUSPENDED' OR suspension_reason IS NOT NULL",
            name="suspension_reason_required",
        ),
        CheckConstraint(
            "lifecycle_status = 'SUSPENDED' OR suspension_reason IS NULL",
            name="suspension_reason_only_when_suspended",
        ),
        CheckConstraint(
            "lifecycle_status <> 'SUSPENDED' OR suspended_at IS NOT NULL",
            name="suspended_at_required",
        ),
        CheckConstraint(
            "lifecycle_status NOT IN ('VERIFIED', 'PUBLISHED', 'SUSPENDED') OR "
            "(risk_level IS NOT NULL AND required_permissions IS NOT NULL AND "
            "confirmation_policy IS NOT NULL AND timeout_seconds IS NOT NULL AND "
            "budget IS NOT NULL AND hooks IS NOT NULL AND "
            "direct_bypass_risk IS NOT NULL AND tool_contract_hash IS NOT NULL AND "
            "verified_at IS NOT NULL)",
            name="verified_fields_required",
        ),
        CheckConstraint(
            "lifecycle_status NOT IN ('PUBLISHED', 'SUSPENDED') OR "
            "(approver_employee_id IS NOT NULL AND approved_at IS NOT NULL AND "
            "approved_contract_hash IS NOT NULL AND "
            "approved_contract_hash = tool_contract_hash AND "
            "published_at IS NOT NULL)",
            name="published_fields_required",
        ),
        CheckConstraint(
            "lifecycle_status <> 'REMOVED' OR removed_at IS NOT NULL",
            name="removed_at_required",
        ),
        Index("ix_dispatch_capabilities_service_id", "service_id"),
        Index("ix_dispatch_capabilities_lifecycle_status", "lifecycle_status"),
        Index("ix_dispatch_capabilities_tool_contract_id", "tool_contract_id"),
        Index(
            "ix_dispatch_capabilities_service_status",
            "service_id",
            "lifecycle_status",
        ),
    )


class DispatchCapabilityCompany(Base):
    """Explicit applicable-company association for a capability."""

    __tablename__ = "dispatch_capability_companies"

    capability_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "dispatch_capabilities.id",
            ondelete="RESTRICT",
        ),
        primary_key=True,
    )
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey(
            "companies.id",
            ondelete="RESTRICT",
            name="fk_dispatch_capability_companies_company_id_companies",
        ),
        primary_key=True,
    )

    __table_args__ = (
        Index("ix_dispatch_capability_companies_company_id", "company_id"),
    )
