"""Server-side plan proposal handling for the Hub request service (P4-4).

Client submissions are untrusted input.  This module derives every business
key, content fingerprint, plan identity, and step expansion on the server
from the published dispatch catalog.  A precheck failure is never silently
degraded (for example to an archive-only plan); findings are returned to the
request layer so the user can make an explicit continue-subset or abort
decision via a plan-level ClarificationQuestion.

Responsibilities kept deliberately inside this module:

* structural validation of the proposal body (static DAG, no free text,
  no dynamic constructs, no credential-like fields);
* catalog resolution and server-side operation keys / fingerprints;
* deterministic call-role mapping (preview / primary_write / verify_readback);
* cross-step output-reference mapping: exact source_step/output_field shape,
  the referenced step must be a declared dependency, the source step's
  allowed_output_fields come from the trusted output-policy registry when a
  policy exists and otherwise from the downstream references themselves;
* transfer-edge validation only when both endpoint policies exist.

Client-side permission checks are NOT done here: they live in the API layer,
which re-verifies live RBAC and scopes against the resolved capabilities.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field, replace
from typing import Any, Mapping, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.governance.tool_contract import per_tool_call_role, per_tool_row_matches
from app.plans.dag import PlanBudgetSpec, PlanDagSpec, PlanStepSpec
from app.plans.keys import (
    _strip_sha256_prefix,
    canonical_operation_fingerprint,
    derive_operation_key,
)
from app.plans.output_policy import (
    FAKE_FINANCE_ADAPTER_ID,
    NEXTCLOUD_ARCHIVE_ADAPTER_ID,
    ContractIdentity,
    derive_producer_output_fields,
    extract_output_references,
    get_output_source_policy,
    get_output_transfer_rule,
)
from app.tasks.errors import TaskError

__all__ = [
    "MAX_PROPOSAL_STEPS",
    "NormalizedProposalStep",
    "PlanExpansion",
    "PlanProposalError",
    "action_id_matches",
    "build_plan_dag_spec",
    "expand_plan_proposal",
    "find_proposal_field_gaps",
    "generate_plan_id",
    "parse_plan_proposal",
    "resolve_call_role",
]

MAX_PROPOSAL_STEPS = 10

# Same shape as the clarification field-name contract; duplicated here because
# ``app.plans`` must not import the clarification service module wholesale.
_CLARIFY_FIELD_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")

# Connector identity for Nextcloud archive steps (contract §2 frozen
# ``conn_*`` value, same literal as app.plans.handoffs).  The plans layer
# must not import app.governance.nextcloud_policy (core boundary rule), so
# the trusted identity is frozen here instead of crossing the domain line.
_NEXTCLOUD_CONNECTOR_ID = "conn_nextcloud_mcp"

_STEP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_ACTION_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,127}$")
_DOMAIN_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_TEMPLATE_EXPR_RE = re.compile("(" + re.escape("{{") + "|" + re.escape(chr(36) + chr(123)) + ")")
_MAX_SCAN_DEPTH = 16
_FORBIDDEN_ARGUMENT_KEYS = frozenset(
    {
        "credential",
        "credentials",
        "password",
        "secret",
        "token",
        "access_token",
        "api_key",
        "authorization",
    }
)
_STEP_KEYS = frozenset({"step_id", "action_id", "depends_on", "arguments"})
_PLAN_KEYS = frozenset({"proposed_steps", "budget"})
_FREE_TEXT_KEYS = frozenset(
    {"text", "natural_text", "prompt", "message", "instruction"}
)
_RETRY_BUDGET_HEADROOM = 2


class PlanProposalError(Exception):
    """Structural rejection of an untrusted plan proposal (maps to 422)."""

    def __init__(self, reason_code: str, message: str) -> None:
        self.reason_code = reason_code
        self.message = message
        super().__init__(f"{reason_code}: {message}")


@dataclass(frozen=True)
class NormalizedProposalStep:
    """One validated proposal step with server-parsed structure."""

    step_id: str
    action_id: str
    depends_on: tuple[str, ...]
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PlanExpansion:
    """Result of resolving proposal steps against the published catalog.

    The resolutions tuple carries the per-step catalog facts (required
    permissions, declaration, driver kind, capability name) so the API layer
    can run the live RBAC and scope precheck without re-querying the catalog.
    """

    specs: tuple[PlanStepSpec, ...]
    findings: tuple[dict[str, str], ...]
    resolutions: tuple[dict[str, Any], ...] = ()

    @property
    def blocked_step_ids(self) -> tuple[str, ...]:
        return tuple(f["step_id"] for f in self.findings)


def _reject_free_text_keys(raw: Mapping[str, Any]) -> None:
    for key in raw.keys():
        if isinstance(key, str) and key.strip().lower() in _FREE_TEXT_KEYS:
            raise PlanProposalError(
                "free_text_rejected",
                "free-form request text is not accepted; use structured actions or plans",
            )


def _scan_no_dynamic_constructs(value: Any, *, depth: int = 0) -> None:
    if depth > _MAX_SCAN_DEPTH:
        raise PlanProposalError(
            "plan_untrusted_definition",
            "argument nesting exceeds the allowed depth",
        )
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and key.strip().lower() in _FORBIDDEN_ARGUMENT_KEYS:
                raise PlanProposalError(
                    "plan_untrusted_definition",
                    f"argument field {key!r} is not accepted from clients",
                )
            if isinstance(key, str) and _TEMPLATE_EXPR_RE.search(key):
                raise PlanProposalError(
                    "plan_untrusted_definition",
                    "dynamic template constructs are rejected",
                )
            _scan_no_dynamic_constructs(item, depth=depth + 1)
    elif isinstance(value, (list, tuple)) and not isinstance(value, (str, bytes)):
        for item in value:
            _scan_no_dynamic_constructs(item, depth=depth + 1)
    elif isinstance(value, str) and _TEMPLATE_EXPR_RE.search(value):
        raise PlanProposalError(
            "plan_untrusted_definition",
            "dynamic template constructs are rejected",
        )


def parse_plan_proposal(raw: Mapping[str, Any]) -> list[NormalizedProposalStep]:
    """Validate the untrusted plan body and return steps in DAG order."""

    if not isinstance(raw, Mapping):
        raise PlanProposalError("plan_untrusted_definition", "plan must be an object")
    _reject_free_text_keys(raw)
    unknown = set(raw.keys()) - _PLAN_KEYS
    if unknown:
        raise PlanProposalError(
            "plan_untrusted_definition",
            f"unknown plan fields: {sorted(str(k) for k in unknown)}",
        )
    steps_raw = raw.get("proposed_steps")
    if not isinstance(steps_raw, list) or not (
        1 <= len(steps_raw) <= MAX_PROPOSAL_STEPS
    ):
        raise PlanProposalError(
            "plan_untrusted_definition",
            f"proposed_steps must be a list of 1..{MAX_PROPOSAL_STEPS} steps",
        )

    parsed: dict[str, NormalizedProposalStep] = {}
    for item in steps_raw:
        if not isinstance(item, Mapping):
            raise PlanProposalError(
                "plan_untrusted_definition", "each step must be an object"
            )
        unknown_step = set(item.keys()) - _STEP_KEYS
        if unknown_step:
            raise PlanProposalError(
                "plan_untrusted_definition",
                f"unknown step fields: {sorted(str(k) for k in unknown_step)}",
            )
        step_id = item.get("step_id")
        action_id = item.get("action_id")
        if not isinstance(step_id, str) or not _STEP_ID_RE.fullmatch(step_id):
            raise PlanProposalError(
                "plan_untrusted_definition", "step_id format is invalid"
            )
        if step_id in parsed:
            raise PlanProposalError(
                "plan_untrusted_definition", f"duplicate step_id {step_id!r}"
            )
        if not isinstance(action_id, str) or not _ACTION_ID_RE.fullmatch(action_id):
            raise PlanProposalError(
                "plan_untrusted_definition", "action_id format is invalid"
            )
        depends_raw = item.get("depends_on", [])
        if not isinstance(depends_raw, list) or any(
            not isinstance(d, str) for d in depends_raw
        ):
            raise PlanProposalError(
                "plan_untrusted_definition", "depends_on must be a string list"
            )
        arguments = item.get("arguments", {})
        if not isinstance(arguments, Mapping):
            raise PlanProposalError(
                "plan_untrusted_definition", "arguments must be an object"
            )
        _scan_no_dynamic_constructs(arguments)
        parsed[step_id] = NormalizedProposalStep(
            step_id=step_id,
            action_id=action_id,
            depends_on=tuple(dict.fromkeys(depends_raw)),
            arguments=dict(arguments),
        )

    for step in parsed.values():
        for dep in step.depends_on:
            if dep == step.step_id:
                raise PlanProposalError(
                    "plan_untrusted_definition",
                    f"step {step.step_id!r} depends on itself",
                )
            if dep not in parsed:
                raise PlanProposalError(
                    "plan_untrusted_definition",
                    f"step {step.step_id!r} depends on unknown step {dep!r}",
                )

    remaining = {sid: set(s.depends_on) for sid, s in parsed.items()}
    ordered: list[NormalizedProposalStep] = []
    ready = sorted(sid for sid, deps in remaining.items() if not deps)
    emitted = set(ready)
    while ready:
        sid = ready.pop(0)
        ordered.append(parsed[sid])
        for other, deps in remaining.items():
            if sid in deps:
                deps.discard(sid)
                if not deps and other not in emitted:
                    emitted.add(other)
                    ready.append(other)
        ready.sort()
    if len(ordered) != len(parsed):
        raise PlanProposalError(
            "plan_untrusted_definition", "plan contains a dependency cycle"
        )
    return ordered


def action_id_matches(action_id: str, hub_tool_name: str, contract_id: str) -> bool:
    return action_id == hub_tool_name or action_id == contract_id


def find_proposal_field_gaps(
    steps: Sequence[NormalizedProposalStep],
) -> dict[str, list[dict[str, str]]]:
    """Find explicit unfilled proposal fields that need user input.

    A gap is a top-level argument whose value is ``None`` or blank: the
    proposal itself declares the field but defers its value.  This is the
    only trusted source for plan-level fill questions -- the server derives
    the field list from the submitted proposal, never from client hints.
    A field may be declared on several steps of one capability family
    (online-handoff preview and write steps must carry identical argument
    templates), so the binding maps every still-unfilled declaration of a
    field and one validated answer fills them together.
    """

    gaps: dict[str, list[dict[str, str]]] = {}
    for step in steps:
        for key, value in step.arguments.items():
            unpopulated = value is None or (
                isinstance(value, str) and not value.strip()
            )
            if not unpopulated:
                continue
            if not isinstance(key, str) or not _CLARIFY_FIELD_RE.fullmatch(key):
                raise PlanProposalError(
                    "plan_untrusted_definition",
                    f"step {step.step_id!r} declares unfilled field {key!r} "
                    "that cannot be requested as a clarification field",
                )
            gaps.setdefault(key, []).append(
                {"step_id": step.step_id, "argument": key}
            )
    return gaps


def resolve_call_role(action_id: str, internal_operation: str | None) -> str:
    """Deterministic server-side call role for a proposal action.

    Preview intents, read-only verification actions (read-back), and write
    actions are distinguished by the action/operation name.  Read-back must
    freeze as verify_readback so downstream reference consumption and ledger
    roles follow sections 3.1 and 5.3 verbatim.
    """

    role = per_tool_call_role(action_id)
    if role is not None:
        return role
    lowered = action_id.lower()
    operation = (internal_operation or "").lower()
    if "preview" in lowered or "preview" in operation:
        return "preview"
    if ".read" in lowered or operation.endswith("read"):
        return "verify_readback"
    return "primary_write"


def _published_capability_rows(
    session: Session, *, company_id: int
) -> list[tuple[DispatchService, DispatchCapability]]:
    return list(
        session.execute(
            select(DispatchService, DispatchCapability)
            .join(
                DispatchServiceCompany,
                DispatchServiceCompany.service_id == DispatchService.id,
            )
            .join(
                DispatchCapability,
                DispatchCapability.service_id == DispatchService.id,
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
                DispatchCapability.tool_contract_hash.is_not(None),
            )
            .order_by(
                DispatchService.service_key,
                DispatchCapability.tool_contract_id,
                DispatchCapability.tool_contract_version,
                DispatchCapability.id,
            )
            .execution_options(populate_existing=True)
        ).all()
    )


def _resolve_published_action(
    rows: Sequence[tuple[DispatchService, DispatchCapability]],
    action_id: str,
) -> tuple[
    tuple[DispatchService, DispatchCapability] | None,
    list[tuple[DispatchService, DispatchCapability]],
]:
    """Resolve one action deterministically or report an explicit ambiguity.

    Exact hub-tool aliases take precedence over raw contract ids.  Within the
    winning namespace every published candidate counts: choosing the first
    version would make plan expansion depend on row order and silently bind a
    different contract version.
    """

    alias_matches = [
        (svc, cap) for svc, cap in rows if cap.hub_tool_name == action_id
    ]
    if alias_matches:
        candidates = alias_matches
    else:
        candidates = [
            (svc, cap) for svc, cap in rows if cap.tool_contract_id == action_id
        ]
    if len(candidates) == 1:
        return candidates[0], []
    return None, candidates


def _sanitize_identifier(value: str, *, prefix: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]", "_", value.strip().lower())
    if not _DOMAIN_RE.fullmatch(cleaned):
        cleaned = f"{prefix}{cleaned}"[:64]
    if not _DOMAIN_RE.fullmatch(cleaned):
        cleaned = f"{prefix}op"
    return cleaned


# Trusted-contract natural business identifiers (design section 3.1: the
# business key is resolved server-side from org/domain/action plus the stable
# natural identifier of the concrete business object).  archive.files_create
# dedupes on the frozen source-document identifier; voucher_draft.create
# dedupes on the invoice reference.  Never fall back to a per-request UUID.
_TRUSTED_NATURAL_ID_FIELDS: dict[str, tuple[str, ...]] = {
    "archive.files_create": ("invoice_file",),
    "voucher_draft.create": ("invoice_ref",),
}


def _identity_for(
    svc_row: DispatchService, cap_row: DispatchCapability
) -> ContractIdentity:
    return ContractIdentity(
        adapter_id=svc_row.internal_adapter_id,
        adapter_version=svc_row.internal_adapter_version,
        internal_operation=cap_row.internal_operation,
        tool_contract_id=cap_row.tool_contract_id,
        tool_contract_version=cap_row.tool_contract_version,
        driver_kind=svc_row.driver_kind or "internal_in_process",
    )


def _connector_id_for(svc_row: DispatchService) -> str:
    """Map a published service to the connector identity policy evaluates."""

    adapter_id = (svc_row.internal_adapter_id or "").strip()
    if adapter_id == NEXTCLOUD_ARCHIVE_ADAPTER_ID:
        return _NEXTCLOUD_CONNECTOR_ID
    sanitized = _sanitize_identifier(svc_row.service_key, prefix="svc_")
    return f"conn_{sanitized}"


def _is_online_nextcloud(
    svc_row: DispatchService, cap_row: DispatchCapability
) -> bool:
    """Whether a published capability is served by the online B2 connector."""

    return (
        svc_row.driver_kind == "mcp_streamable_http"
        and cap_row.tool_contract_id.startswith("nextcloud.")
    )


def _resource_scope_for(
    svc_row: DispatchService, cap_row: DispatchCapability
) -> dict[str, Any]:
    """Concrete connector scope whose classifications policy gates accept."""

    if _is_online_nextcloud(svc_row, cap_row):
        # B2 accepts only its own connector identity on handoff steps.
        return {
            "scope_type": "connector",
            "connector_ids": [_NEXTCLOUD_CONNECTOR_ID],
            "data_classifications": ["public", "internal", "confidential"],
        }
    adapter_id = (svc_row.internal_adapter_id or "").strip()
    classifications = (
        ["public", "internal", "confidential"]
        if adapter_id == NEXTCLOUD_ARCHIVE_ADAPTER_ID
        else ["internal"]
    )
    return {
        "scope_type": "connector",
        "connector_ids": [_connector_id_for(svc_row)],
        "data_classifications": classifications,
    }


def _completion_condition_for(svc_row: DispatchService) -> dict[str, Any]:
    """Freeze the deterministic completion criteria used at dispatch time."""

    adapter_id = (svc_row.internal_adapter_id or "").strip()
    is_test_double = adapter_id == FAKE_FINANCE_ADAPTER_ID
    evidence_ref = (
        "evidence:test_double:hub:in_process:verified"
        if is_test_double
        else "evidence:hub:in_process:verified"
    )
    return {
        "completion_criteria": [
            {
                "criterion_id": "crit_hub_exec",
                "type": "verifier_result",
                "verifier": {
                    "verifier_id": "ver_hub_in_process",
                    "version": "1.0.0",
                },
                "expected": "passed",
                "evidence_ref": evidence_ref,
            }
        ]
    }


def _map_output_edges(
    *,
    steps: Sequence[NormalizedProposalStep],
    identities_by_step: dict[str, ContractIdentity],
) -> tuple[dict[str, tuple[str, ...]], list[dict[str, str]]]:
    """Validate output references and derive allowed_output_fields per step.

    Returns the per-step allowed output fields plus findings for transfer
    edges that conflict with the trusted output-policy registry.  Steps
    without a registered source policy derive their allowed output fields
    from the downstream references (each reference was already validated to
    be exact-shape and dependency-declared).
    """

    findings: list[dict[str, str]] = []
    ref_edges: list[tuple[str, str, str, str]] = []
    for step in steps:
        try:
            refs = extract_output_references(step.arguments)
        except TaskError as exc:
            raise PlanProposalError(
                "plan_untrusted_definition",
                f"invalid output reference in step {step.step_id!r}: {exc}",
            ) from None
        for ref in refs:
            if ref.source_step not in step.depends_on:
                raise PlanProposalError(
                    "plan_untrusted_definition",
                    f"step {step.step_id!r} consumes output of {ref.source_step!r} "
                    "without declaring the dependency",
                )
            ref_edges.append(
                (ref.source_step, ref.output_field, step.step_id, ref.input_field)
            )

    producer_fields = derive_producer_output_fields(
        {step.step_id: step.arguments for step in steps}
    )
    allowed: dict[str, set[str]] = {
        step.step_id: set(producer_fields.get(step.step_id, ())) for step in steps
    }

    for step_id, fields in allowed.items():
        identity = identities_by_step.get(step_id)
        policy = (
            get_output_source_policy(identity) if identity is not None else None
        )
        if policy is not None:
            unauthorized = fields - set(policy.fields.keys())
            if unauthorized:
                findings.append(
                    {
                        "step_id": step_id,
                        "reason_code": "output_field_not_allowed",
                        "detail": "source policy does not whitelist: "
                        + ",".join(sorted(unauthorized)),
                    }
                )
                fields -= unauthorized
    for src_step, src_field, dst_step, dst_field in ref_edges:
        src_identity = identities_by_step.get(src_step)
        dst_identity = identities_by_step.get(dst_step)
        if src_identity is None or dst_identity is None:
            continue
        src_policy = get_output_source_policy(src_identity)
        if src_policy is None:
            continue
        rule = get_output_transfer_rule(
            source=src_identity,
            source_field=src_field,
            target=dst_identity,
            target_field=dst_field,
        )
        if rule is None:
            findings.append(
                {
                    "step_id": dst_step,
                    "reason_code": "output_transfer_not_allowed",
                    "detail": f"no trusted transfer rule {src_step}.{src_field} "
                    f"-> {dst_step}.{dst_field}",
                }
            )
    return {sid: tuple(sorted(fields)) for sid, fields in allowed.items()}, findings


def expand_plan_proposal(
    session: Session,
    *,
    company_id: int,
    steps: Sequence[NormalizedProposalStep],
    registry: Any | None = None,
) -> PlanExpansion:
    """Resolve each action against the company-visible catalog (server-side)."""

    # Imported lazily to avoid an api -> plans -> api import cycle.
    from app.dispatch.catalog.service import check_dispatch_gate

    rows = _published_capability_rows(session, company_id=company_id)
    specs_by_step: dict[str, PlanStepSpec] = {}
    identities_by_step: dict[str, ContractIdentity] = {}
    resolutions: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []

    resolved: dict[str, tuple[DispatchService, DispatchCapability]] = {}
    ambiguous: dict[str, list[tuple[DispatchService, DispatchCapability]]] = {}
    for step in steps:
        match, candidates = _resolve_published_action(rows, step.action_id)
        if match is not None:
            resolved[step.step_id] = match
        elif candidates:
            ambiguous[step.step_id] = candidates

    # Online-handoff pairing (P4-3 triplet contract): a preview step whose
    # published capability is 'X.preview' shares the family action 'X' and
    # mirrors the business arguments of the single write step that directly
    # depends on it and resolves to 'X'.  Output-edge references are never
    # mirrored: the preview step precedes the write step and cannot consume
    # its outputs.
    preview_pairing: dict[str, tuple[str, dict[str, Any]]] = {}
    for step in steps:
        match = resolved.get(step.step_id)
        if match is None:
            continue
        _svc_row, cap_row = match
        contract_id = cap_row.tool_contract_id
        if not contract_id.endswith(".preview"):
            continue
        base_contract = contract_id[: -len(".preview")]
        siblings = []
        for other in steps:
            if (
                other.step_id == step.step_id
                or step.step_id not in other.depends_on
            ):
                continue
            other_match = resolved.get(other.step_id)
            if other_match is None:
                continue
            other_cap = other_match[1]
            if (
                other_cap.tool_contract_id == base_contract
                and other_cap.tool_contract_version
                == cap_row.tool_contract_version
            ):
                siblings.append(other)
        if len(siblings) != 1:
            continue
        sibling = siblings[0]
        try:
            edge_refs = extract_output_references(sibling.arguments)
        except TaskError:
            edge_refs = ()
        excluded = {ref.input_field for ref in edge_refs}
        mirrored = {
            key: value
            for key, value in sibling.arguments.items()
            if key not in excluded
        }
        preview_pairing[step.step_id] = (base_contract, mirrored, sibling.step_id)

    for step in steps:
        ambiguous_candidates = ambiguous.get(step.step_id)
        if ambiguous_candidates:
            findings.append(
                {
                    "step_id": step.step_id,
                    "reason_code": "capability_ambiguous",
                    "detail": "action matches multiple published capabilities: "
                    + ", ".join(
                        f"{svc_row.service_key}:"
                        f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
                        for svc_row, cap_row in ambiguous_candidates
                    ),
                }
            )
            continue
        match = resolved.get(step.step_id)
        if match is None:
            findings.append(
                {
                    "step_id": step.step_id,
                    "reason_code": "capability_unavailable",
                    "detail": "action is not published for this company",
                }
            )
            continue
        svc_row, cap_row = match
        capability_id = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
        if not per_tool_row_matches(capability_id, cap_row):
            findings.append(
                {
                    "step_id": step.step_id,
                    "reason_code": "capability_gate_denied",
                    "detail": "per-tool contract does not match its pinned tool",
                }
            )
            continue
        gate = check_dispatch_gate(
            session,
            company_id=company_id,
            service_key=svc_row.service_key,
            tool_contract_id=cap_row.tool_contract_id,
            tool_contract_version=cap_row.tool_contract_version,
            tool_contract_hash=cap_row.tool_contract_hash,
            registry=registry,
        )
        if not gate.allowed:
            findings.append(
                {
                    "step_id": step.step_id,
                    "reason_code": "capability_gate_denied",
                    "detail": "capability gate refused this action",
                }
            )
            continue

        pairing = preview_pairing.get(step.step_id)
        # A paired preview must name the same upstream tool as its write sibling
        # under the "<hub name>.preview" alias. The full locked tool map is
        # checked by the connector, which this layer must not import.
        if (
            pairing is not None
            and _is_online_nextcloud(svc_row, cap_row)
            and cap_row.upstream_tool_name
        ):
            sibling_cap = resolved[pairing[2]][1]
            if (
                sibling_cap.upstream_tool_name != cap_row.upstream_tool_name
                or sibling_cap.mapping_version != cap_row.mapping_version
                or cap_row.hub_tool_name != f"{sibling_cap.hub_tool_name}.preview"
            ):
                findings.append(
                    {
                        "step_id": step.step_id,
                        "reason_code": "capability_gate_denied",
                        "detail": "preview and write tool names do not match",
                    }
                )
                continue

        identity = _identity_for(svc_row, cap_row)
        capability_name = f"{cap_row.tool_contract_id}@{cap_row.tool_contract_version}"
        resolutions.append(
            {
                "step_id": step.step_id,
                "service_id": svc_row.id,
                "service_key": svc_row.service_key,
                "capability_name": capability_name,
                "required_permissions": list(cap_row.required_permissions or []),
                "declaration": cap_row.declaration,
                "driver_kind": svc_row.driver_kind,
                "identity": identity,
            }
        )
        identities_by_step[step.step_id] = identity

        # A paired preview step belongs to the same business operation as its
        # write sibling: the triplet validator requires one shared operation
        # binding, so the family (write) contract id anchors the derivation.
        if pairing is not None:
            canonical_action, argument_template = pairing[0], pairing[1]
        else:
            canonical_action = cap_row.hub_tool_name or cap_row.tool_contract_id
            argument_template = dict(step.arguments)
        # Online Nextcloud steps carry the upstream tool name: B2 binds,
        # forwards and verifies by it, while clients keep submitting Hub names.
        if _is_online_nextcloud(svc_row, cap_row) and cap_row.upstream_tool_name:
            canonical_action = cap_row.upstream_tool_name
        call_role = resolve_call_role(
            cap_row.tool_contract_id, cap_row.internal_operation
        )
        # Stable business-key derivation aligned with the single-step path:
        # raw service domain and raw internal operation (exactly the inputs
        # the single-step submit path passes to derive_operation_key), plus a
        # trusted natural identifier frozen from the server-side canonical
        # arguments.  Unmapped/unknown identifiers fall back to the canonical
        # content fingerprint, which is persistent dedup across requests and
        # channels and never a per-request UUID.  A paired preview derives its
        # identity from the write sibling so the triplet stays one operation.
        if pairing is not None:
            key_svc_row, key_cap_row = resolved[pairing[2]]
            key_arguments = pairing[1]
        else:
            key_svc_row, key_cap_row = svc_row, cap_row
            key_arguments = argument_template
        business_domain = str(key_svc_row.service_key)
        # External connector capabilities carry no in-process operation; the
        # stable hub alias (or contract id) is their canonical action.
        action = str(
            key_cap_row.internal_operation
            or key_cap_row.hub_tool_name
            or key_cap_row.tool_contract_id
        )
        _cleaned, fingerprint = canonical_operation_fingerprint(argument_template)
        key_action = str(
            key_cap_row.internal_operation
            or key_cap_row.hub_tool_name
            or key_cap_row.tool_contract_id
        )
        natural_fields = _TRUSTED_NATURAL_ID_FIELDS.get(key_action, ())
        natural_id = next(
            (
                str(key_arguments[field])
                for field in natural_fields
                if isinstance(key_arguments.get(field), str)
                and key_arguments[field].strip()
            ),
            None,
        )
        if natural_id is None:
            natural_id = f"sha256:{_strip_sha256_prefix(fingerprint)}"
        operation_key, _natural_key, _origin = derive_operation_key(
            business_domain=business_domain,
            action=action,
            natural_id=natural_id,
            explicit_operation_key=None,
        )
        resolutions[-1]["operation_domain"] = business_domain
        resolutions[-1]["operation_action"] = action
        specs_by_step[step.step_id] = PlanStepSpec(
            step_id=step.step_id,
            action_id=canonical_action,
            call_role=call_role,
            service_key=svc_row.service_key,
            tool_contract_id=cap_row.tool_contract_id,
            tool_contract_version=cap_row.tool_contract_version,
            tool_contract_hash=cap_row.tool_contract_hash,
            resource_scope=_resource_scope_for(svc_row, cap_row),
            argument_template=argument_template,
            completion_condition=_completion_condition_for(svc_row),
            depends_on=tuple(step.depends_on),
            allowed_input_fields=tuple(sorted(argument_template.keys())),
            allowed_output_fields=(),
            operation_key=operation_key,
            operation_fingerprint=fingerprint,
        )

    # A paired preview step shares the write sibling's operation identity
    # verbatim (same generated key and identical mirrored arguments produce
    # the same fingerprint), so coordinator-side explicit bindings validate
    # and the persisted triplet carries one operation_id.
    for preview_id, (_base, _mirror, sibling_id) in preview_pairing.items():
        sibling_spec = specs_by_step.get(sibling_id)
        preview_spec = specs_by_step.get(preview_id)
        if sibling_spec is None or preview_spec is None:
            continue
        specs_by_step[preview_id] = replace(
            preview_spec,
            operation_key=sibling_spec.operation_key,
            operation_fingerprint=sibling_spec.operation_fingerprint,
        )

    allowed_map, edge_findings = _map_output_edges(
        steps=steps,
        identities_by_step=identities_by_step,
    )
    findings.extend(edge_findings)
    specs: list[PlanStepSpec] = []
    for step in steps:
        spec = specs_by_step.get(step.step_id)
        if spec is None:
            continue
        if any(f["step_id"] == step.step_id for f in findings):
            continue
        specs.append(
            PlanStepSpec(
                step_id=spec.step_id,
                action_id=spec.action_id,
                call_role=spec.call_role,
                service_key=spec.service_key,
                tool_contract_id=spec.tool_contract_id,
                tool_contract_version=spec.tool_contract_version,
                tool_contract_hash=spec.tool_contract_hash,
                resource_scope=spec.resource_scope,
                argument_template=spec.argument_template,
                completion_condition=spec.completion_condition,
                depends_on=spec.depends_on,
                allowed_input_fields=spec.allowed_input_fields,
                allowed_output_fields=allowed_map.get(spec.step_id, ()),
                operation_key=spec.operation_key,
                operation_fingerprint=spec.operation_fingerprint,
            )
        )
    return PlanExpansion(
        specs=tuple(specs),
        findings=tuple(findings),
        resolutions=tuple(resolutions),
    )


def generate_plan_id() -> str:
    return f"plan_{uuid.uuid4().hex}"


def build_plan_dag_spec(
    *,
    company_id: int,
    plan_id: str,
    revision: int,
    input_revision: int,
    requester_principal_id: str,
    owner_principal_id: str,
    specs: Sequence[PlanStepSpec],
    budget_max_calls: int | None = None,
) -> PlanDagSpec:
    """Assemble the trusted server-side DAG envelope for the coordinator.

    The call budget keeps headroom for legitimate retries (timeouts route
    through reconciliation instead of blind rewrites); retries stay bounded
    by per-step max_attempts and the budget ledger.
    """

    from app.plans import dag as dag_module

    max_steps_default = getattr(
        dag_module, "MAX_EXPANDED_STEPS", MAX_PROPOSAL_STEPS
    )
    if budget_max_calls is not None and budget_max_calls > 0:
        max_calls = budget_max_calls
    else:
        max_calls = max(1, len(specs)) * _RETRY_BUDGET_HEADROOM
    # The DAG validator rejects plans whose summed per-step timeout budget
    # exceeds budget.max_runtime_seconds.  A server-assembled envelope must
    # cover the steps it itself expanded, so derive the runtime budget from
    # the same per-step timeouts instead of the 300s single-step default.
    max_runtime_seconds = max(
        300,
        sum(spec.timeout_seconds * max(1, spec.estimated_calls) for spec in specs),
    )
    budget = PlanBudgetSpec(
        max_calls=max_calls,
        max_steps=max(max_steps_default, len(specs)),
        max_runtime_seconds=max_runtime_seconds,
    )
    return PlanDagSpec(
        company_id=company_id,
        plan_id=plan_id,
        revision=revision,
        input_revision=input_revision,
        requester_principal_id=requester_principal_id,
        owner_principal_id=owner_principal_id,
        budget=budget,
        steps=tuple(specs),
    )
