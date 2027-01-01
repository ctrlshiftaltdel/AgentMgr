"""Catalog-backed tool contract lookup shared by Task, Decision, Grant and PEP.

The dispatch service catalog (P1B-1) is the single source of truth for a
capability's risk level, contract identity (``tool_contract_id``), semantic
contract version and locked content hash.  Task submission and every later gate
(``re-evaluate``, clarification, approval, confirmation, retry and the pre-call
PEP check) re-read the catalog through this module instead of trusting a
caller-supplied or hardcoded value.

The catalog stores the locked hash as 64 lowercase hex characters (P1B-1
migration ``0017``), while the governance release/grant contract serializes the
same digest with the ``sha256:`` prefix.  :func:`normalize_tool_contract_hash`
converts between the two representations without changing the digest; all
comparisons in this repository normalize first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.governance.errors import GovernanceError
from app.governance.nextcloud_tool_ids import (
    is_per_tool_capability,
    per_tool_spec,
    per_tool_spec_for_contract,
)
from app.governance.policies import CAPABILITY_PATTERN, RISK_LEVELS

__all__ = [
    "CATALOG_ID_PATTERN",
    "FAIL_CLOSED_UNKNOWN_RISK",
    "RAW_TOOL_CONTRACT_HASH_PATTERN",
    "SEMVER_PATTERN",
    "ToolContract",
    "lookup_catalog_confirmation_policy",
    "normalize_tool_contract_hash",
    "normalized_tool_contract_hash",
    "per_tool_call_role",
    "per_tool_row_matches",
    "resolve_catalog_confirmation_policy",
    "resolve_tool_contract",
    "tool_contract_hash_matches",
    "tool_contract_id_is_valid",
    "tool_contract_version_is_valid",
]

#: Catalog tool_contract_id values use the service-key dotted lowercase form
#: (P1B-1); the frozen Grant schema additionally uses the legacy ``cat_*``
#: namespace for older governance-only callers.  Both are accepted so historical
#: records remain readable while catalog-bound flows carry the catalog identity.
CATALOG_ID_PATTERN = re.compile(
    r"^(?:cat_[A-Za-z0-9][A-Za-z0-9_-]{3,63}"
    r"|[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*)$"
)
SEMVER_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
RAW_TOOL_CONTRACT_HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")
_PREFIXED_HASH_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$")

#: Risk used only for a task-less pre-evaluation when no published catalog
#: contract exists yet.  It is deliberately the highest level (fail closed):
#: evaluating an unregistered capability may never look safer than the real
#: declaration.  Task-bound operations never use this fallback.
FAIL_CLOSED_UNKNOWN_RISK = "critical"


def _fail(reason: str, **context: Any) -> GovernanceError:
    return GovernanceError(
        "tool_contract_mismatch", context={"reason": reason, **context}
    )


def tool_contract_id_is_valid(value: Any) -> bool:
    return isinstance(value, str) and bool(CATALOG_ID_PATTERN.fullmatch(value))


def tool_contract_version_is_valid(value: Any) -> bool:
    return isinstance(value, str) and bool(SEMVER_PATTERN.fullmatch(value))


def normalize_tool_contract_hash(value: Any) -> str | None:
    """Return the bare 64-hex digest, or ``None`` when malformed."""

    if not isinstance(value, str):
        return None
    if _PREFIXED_HASH_PATTERN.fullmatch(value):
        return value[len("sha256:") :]
    if RAW_TOOL_CONTRACT_HASH_PATTERN.fullmatch(value):
        return value
    return None


def normalized_tool_contract_hash(value: Any) -> str | None:
    """Return the governance serialization form (``sha256:<hex>``)."""

    digest = normalize_tool_contract_hash(value)
    return f"sha256:{digest}" if digest is not None else None


def tool_contract_hash_matches(left: Any, right: Any) -> bool:
    left_digest = normalize_tool_contract_hash(left)
    right_digest = normalize_tool_contract_hash(right)
    return left_digest is not None and left_digest == right_digest


@dataclass(frozen=True)
class ToolContract:
    """Resolved directory authority for one task capability."""

    service_key: str
    tool_contract_id: str
    tool_contract_version: str
    tool_contract_hash: str
    risk: str
    confirmation_policy: str | None = None
    driver_kind: str | None = None
    hub_tool_name: str | None = None
    upstream_tool_name: str | None = None
    mapping_version: str | None = None
    internal_adapter_id: str | None = None
    internal_adapter_version: str | None = None
    internal_operation: str | None = None

    def decision_document(self) -> dict[str, str]:
        """Shape stored in Decision ``constraints.tool_contract``."""

        return {
            "catalog_id": self.tool_contract_id,
            "version": self.tool_contract_version,
            "content_hash": self.tool_contract_hash,
        }

    def task_document(self) -> dict[str, str]:
        """Shape stored in the task record's contract binding."""

        return {
            "service_key": self.service_key,
            "tool_contract_id": self.tool_contract_id,
            "tool_contract_version": self.tool_contract_version,
            "tool_contract_hash": self.tool_contract_hash,
        }


def resolve_tool_contract(
    session: Session,
    *,
    company_id: int | None,
    capability: str,
    registry: Any = None,
) -> ToolContract:
    """Resolve one capability to its published, applicable catalog contract.

    Resolution goes through the catalog dispatch gate, so unknown, unpublished,
    suspended (including contract drift), removed, out-of-company or
    hash-mismatched entries all fail closed with ``tool_contract_mismatch``.
    """

    if not isinstance(company_id, int) or isinstance(company_id, bool):
        raise GovernanceError(
            "identity_unverified",
            context={"field": "company_id", "reason": "company_scope_missing"},
        )
    if not isinstance(capability, str) or not CAPABILITY_PATTERN.fullmatch(
        capability
    ):
        raise _fail(
            "malformed_capability", capability_format="invalid"
        )
    tool_contract_id, tool_contract_version = capability.rsplit("@", 1)

    # Imported lazily: ``app.dispatch.catalog`` imports governance policy
    # constants, and keeping this import local avoids an import cycle during
    # standalone model-module loading.
    from app.dispatch.catalog.models import DispatchCapability, DispatchService
    from app.dispatch.catalog.service import check_dispatch_gate

    rows = session.execute(
        select(DispatchCapability, DispatchService)
        .join(DispatchService, DispatchCapability.service_id == DispatchService.id)
        .where(
            DispatchCapability.tool_contract_id == tool_contract_id,
            DispatchCapability.tool_contract_version == tool_contract_version,
        )
        .execution_options(populate_existing=True)
    ).all()
    if not rows:
        raise _fail(
            "unknown_contract",
            tool_contract_id=tool_contract_id,
            tool_contract_version=tool_contract_version,
        )

    allowed: list[ToolContract] = []
    rejected: set[str] = set()
    for capability_row, service_row in rows:
        if capability_row.tool_contract_hash is None:
            rejected.add("capability_not_published")
            continue
        decision = check_dispatch_gate(
            session,
            company_id=company_id,
            service_key=service_row.service_key,
            tool_contract_id=capability_row.tool_contract_id,
            tool_contract_version=capability_row.tool_contract_version,
            tool_contract_hash=capability_row.tool_contract_hash,
            registry=registry,
        )
        if not decision.allowed:
            rejected.add(decision.reason_code or "catalog_rejected")
            continue
        risk = capability_row.risk_level
        if not per_tool_row_matches(capability, capability_row):
            rejected.add("per_tool_mapping_mismatch")
            continue
        if not isinstance(risk, str) or risk not in RISK_LEVELS:
            rejected.add("risk_level_unavailable")
            continue
        allowed.append(
            ToolContract(
                service_key=service_row.service_key,
                tool_contract_id=capability_row.tool_contract_id,
                tool_contract_version=capability_row.tool_contract_version,
                tool_contract_hash=capability_row.tool_contract_hash,
                risk=risk,
                confirmation_policy=capability_row.confirmation_policy,
                driver_kind=service_row.driver_kind,
                hub_tool_name=capability_row.hub_tool_name,
                upstream_tool_name=capability_row.upstream_tool_name,
                mapping_version=capability_row.mapping_version,
                internal_adapter_id=service_row.internal_adapter_id,
                internal_adapter_version=service_row.internal_adapter_version,
                internal_operation=capability_row.internal_operation,
            )
        )

    if len(allowed) == 1:
        return allowed[0]
    if len(allowed) > 1:
        # A task capability identifies a contract id + version, not a service
        # module; two applicable published services claiming the same contract
        # identity are ambiguous and fail closed instead of picking one.
        raise _fail(
            "ambiguous_catalog_contract",
            tool_contract_id=tool_contract_id,
            tool_contract_version=tool_contract_version,
            candidate_count=len(allowed),
        )
    raise _fail(
        "catalog_contract_unavailable",
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        gate_reasons=sorted(rejected),
    )


def per_tool_row_matches(capability: str, row: Any) -> bool:
    """Check a per-tool row against the pinned names and minimum gates.

    Rows outside the per-tool namespace are not constrained here.
    """

    if not is_per_tool_capability(capability):
        return True
    spec = per_tool_spec(capability)
    if spec is None:
        return False
    allowed_policies = {
        "read": {"none", "confirm", "approve", "confirm_and_approve"},
        "confirm": {"confirm", "confirm_and_approve"},
        "approval": {"approve", "confirm_and_approve"},
    }[spec.gate_class]
    return (
        row.hub_tool_name == spec.hub_tool_name
        and row.upstream_tool_name == spec.upstream_tool_name
        and row.mapping_version == spec.mapping_version
        and row.confirmation_policy in allowed_policies
    )


def per_tool_call_role(contract_id: str) -> str | None:
    """Plan call role of a per-tool contract, ``None`` for any other id.

    Per-tool ids do not spell their operation, so the pinned map decides.
    """

    if not is_per_tool_capability(contract_id):
        return None
    spec = per_tool_spec_for_contract(contract_id)
    if spec is not None and spec.is_preview:
        return "preview"
    if spec is not None and spec.gate_class == "read":
        return "verify_readback"
    return "primary_write"


def _company_has_catalog_entry(
    session: Session,
    *,
    company_id: int,
    tool_contract_id: str,
    tool_contract_version: str,
) -> bool:
    """Return True if ``company_id`` has any catalog row for ``(id, version)``."""
    from app.dispatch.catalog.models import (
        DispatchCapability,
        DispatchCapabilityCompany,
        DispatchService,
        DispatchServiceCompany,
    )

    cap_link = session.scalar(
        select(DispatchCapability.id)
        .join(
            DispatchCapabilityCompany,
            DispatchCapabilityCompany.capability_id == DispatchCapability.id,
        )
        .where(
            DispatchCapabilityCompany.company_id == company_id,
            DispatchCapability.tool_contract_id == tool_contract_id,
            DispatchCapability.tool_contract_version == tool_contract_version,
        )
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if cap_link is not None:
        return True
    svc_link = session.scalar(
        select(DispatchCapability.id)
        .join(DispatchService, DispatchCapability.service_id == DispatchService.id)
        .join(
            DispatchServiceCompany,
            DispatchServiceCompany.service_id == DispatchService.id,
        )
        .where(
            DispatchServiceCompany.company_id == company_id,
            DispatchCapability.tool_contract_id == tool_contract_id,
            DispatchCapability.tool_contract_version == tool_contract_version,
        )
        .limit(1)
        .execution_options(populate_existing=True)
    )
    return svc_link is not None


def resolve_catalog_confirmation_policy(
    session: Session,
    *,
    company_id: int | None,
    capability: str | None,
    tool_contract_id: str | None,
    tool_contract_version: str | None,
    tool_contract_hash: str | None,
    registry: Any = None,
) -> tuple[str, str | None]:
    """Classify a request's catalog confirmation-policy binding (company-scoped).

    Returns ``(status, policy)`` where ``status`` is:
    * ``"standalone"`` -- no catalog row exists for this company (supports
      isolated multi-tenant requests and historical ``cat_*`` callers);
    * ``"mismatch"``   -- company has a catalog entry but capability/gate/hash fails;
    * ``"matched"``    -- unique live catalog row passes dispatch gate and hash match.
    """
    if (
        not isinstance(company_id, int)
        or isinstance(company_id, bool)
        or not isinstance(tool_contract_id, str)
        or not isinstance(tool_contract_version, str)
    ):
        return ("mismatch", None)
    digest = normalize_tool_contract_hash(tool_contract_hash)
    if digest is None:
        return ("mismatch", None)

    cap_bound = False
    if isinstance(capability, str) and "@" in capability:
        cap_id, cap_ver = capability.rsplit("@", 1)
        cap_bound = _company_has_catalog_entry(
            session,
            company_id=company_id,
            tool_contract_id=cap_id,
            tool_contract_version=cap_ver,
        )
    req_bound = _company_has_catalog_entry(
        session,
        company_id=company_id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
    )
    if not cap_bound and not req_bound:
        return ("standalone", None)

    if (
        not isinstance(capability, str)
        or capability != f"{tool_contract_id}@{tool_contract_version}"
    ):
        return ("mismatch", None)

    from app.dispatch.catalog.models import (
        DispatchCapability,
        DispatchCapabilityCompany,
        DispatchService,
        DispatchServiceCompany,
    )
    from app.dispatch.catalog.service import check_dispatch_gate

    active_rows = list(
        session.execute(
            select(
                DispatchService.service_key,
                DispatchCapability.tool_contract_hash,
                DispatchCapability.confirmation_policy,
            )
            .join(DispatchService, DispatchCapability.service_id == DispatchService.id)
            .join(
                DispatchServiceCompany,
                DispatchServiceCompany.service_id == DispatchService.id,
            )
            .join(
                DispatchCapabilityCompany,
                DispatchCapabilityCompany.capability_id == DispatchCapability.id,
            )
            .where(
                DispatchServiceCompany.company_id == company_id,
                DispatchCapabilityCompany.company_id == company_id,
                DispatchService.lifecycle_status == "PUBLISHED",
                DispatchCapability.lifecycle_status == "PUBLISHED",
                DispatchCapability.tool_contract_id == tool_contract_id,
                DispatchCapability.tool_contract_version == tool_contract_version,
            )
            .execution_options(populate_existing=True)
        ).all()
    )
    if len(active_rows) != 1:
        return ("mismatch", None)
    service_key, locked_hash, confirmation_policy = active_rows[0]
    gate = check_dispatch_gate(
        session,
        company_id=company_id,
        service_key=service_key,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        tool_contract_hash=digest,
        registry=registry,
    )
    if not gate.allowed or locked_hash != digest:
        return ("mismatch", None)
    return ("matched", confirmation_policy)


def lookup_catalog_confirmation_policy(
    session: Session,
    *,
    company_id: int | None,
    tool_contract_id: str | None,
    tool_contract_version: str | None,
    tool_contract_hash: str | None,
) -> str | None:
    """Return the locked ``confirmation_policy`` for a catalog-bound request."""
    status, policy = resolve_catalog_confirmation_policy(
        session,
        company_id=company_id,
        capability=(
            f"{tool_contract_id}@{tool_contract_version}"
            if isinstance(tool_contract_id, str)
            and isinstance(tool_contract_version, str)
            else None
        ),
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        tool_contract_hash=tool_contract_hash,
    )
    return policy if status == "matched" else None
