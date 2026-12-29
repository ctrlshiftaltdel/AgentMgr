"""Immutable ``StepOutput`` validation, input resolution, and issuance (P4-2 / #200).

Provides the three plan-output primitives:

* :func:`validate_output_edges` -- submit-time check of output declarations,
  cross-step references, published catalog state/organization/hashes, schemas,
  classifications, and bidirectional whitelists;
* :func:`resolve_plan_inputs` -- read-only resolution of downstream step
  arguments strictly from verified ``StepOutput`` snapshots (never from
  ``task.result`` or ``adapter_output``), re-verifying hashes, bindings,
  upstream state, and current receiving permissions without locking upper
  tables or performing network I/O;
* :func:`issue_step_output` -- post-``complete_task``, pre-``release_lease``
  issuance of an immutable ``StepOutput`` snapshot from independent DB fact
  verification bound to ``TaskAttempt``, verification evidence, billed
  ``PlanBudgetLedger`` call, and active ``BusinessOperation`` writer.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchCapabilityCompany,
    DispatchService,
    DispatchServiceCompany,
)
from app.dispatch.contracts import (
    LIVE_ACCEPTANCE_OUTCOMES,
    TEST_DOUBLE_EVIDENCE_PREFIX,
)
from app.governance.policies import payload_hash
from app.governance.tool_contract import tool_contract_hash_matches
from app.plans.models import (
    BusinessOperation,
    BusinessOperationTask,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    PlanStepTask,
)
from app.plans.output_policy import (
    ContractIdentity,
    OutputSourcePolicy,
    OutputTransferRule,
    assert_safe_output_field_name,
    check_schema_compatibility,
    compute_step_output_hash,
    extract_output_references,
    get_output_source_policy,
    get_output_transfer_rule,
    validate_classification_allowed,
    validate_value_against_schema,
)
from app.plans.service import SIDE_EFFECT_CALL_ROLES
from app.tasks.errors import TaskError
from app.tasks.models import Task, TaskAttempt

__all__ = [
    "issue_step_output",
    "resolve_plan_inputs",
    "validate_output_edges",
]

_CALL_ID_RE = re.compile(r"^call_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_LIVE_OUTCOME_VALUES: frozenset[str] = frozenset(
    item.value for item in LIVE_ACCEPTANCE_OUTCOMES
)


@dataclass(frozen=True)
class _ResolvedContract:
    service: DispatchService
    capability: DispatchCapability
    identity: ContractIdentity


def _utcnow(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _step_output_model() -> type[Any]:
    from app.plans import models as plan_models

    model = getattr(plan_models, "StepOutput", None)
    if model is None:
        raise TaskError(
            "task_guard_rejected",
            "StepOutput model is not yet installed (migration 0027 pending)",
            context={"reason": "step_output_model_unavailable"},
        )
    return model


def _resolve_published_contract(
    session: Session,
    *,
    company_id: int,
    step: Any,
    side: str,
) -> _ResolvedContract:
    """Resolve and verify published service + capability + org + hash for ``step``."""
    svc = session.scalar(
        select(DispatchService)
        .where(DispatchService.service_key == step.service_key)
        .execution_options(populate_existing=True)
    )
    if svc is None or svc.lifecycle_status != "PUBLISHED":
        raise TaskError(
            "tool_contract_mismatch",
            "dispatch service is missing or not published",
            context={
                "reason": "service_not_published",
                "side": side,
                "step_id": step.step_id,
            },
        )
    if (
        svc.driver_kind != "internal_in_process"
        or not svc.internal_adapter_id
        or not svc.internal_adapter_version
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "StepOutput requires a published internal_in_process adapter",
            context={
                "reason": "unsupported_driver_kind",
                "side": side,
                "step_id": step.step_id,
            },
        )
    svc_company = session.scalar(
        select(DispatchServiceCompany.company_id).where(
            DispatchServiceCompany.service_id == svc.id,
            DispatchServiceCompany.company_id == company_id,
        )
    )
    if svc_company is None:
        raise TaskError(
            "tool_contract_mismatch",
            "dispatch service is not applicable to this company",
            context={
                "reason": "service_company_not_applicable",
                "side": side,
                "step_id": step.step_id,
            },
        )

    cap = session.scalar(
        select(DispatchCapability)
        .where(
            DispatchCapability.service_id == svc.id,
            DispatchCapability.tool_contract_id == step.tool_contract_id,
            DispatchCapability.tool_contract_version == step.tool_contract_version,
        )
        .execution_options(populate_existing=True)
    )
    if (
        cap is None
        or cap.lifecycle_status != "PUBLISHED"
        or not cap.internal_operation
        or not tool_contract_hash_matches(
            cap.tool_contract_hash, step.tool_contract_hash
        )
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "dispatch capability is unpublished, incomplete, or hash-drifted",
            context={
                "reason": "capability_unavailable_or_drifted",
                "side": side,
                "step_id": step.step_id,
            },
        )
    cap_company = session.scalar(
        select(DispatchCapabilityCompany.company_id).where(
            DispatchCapabilityCompany.capability_id == cap.id,
            DispatchCapabilityCompany.company_id == company_id,
        )
    )
    if cap_company is None:
        raise TaskError(
            "tool_contract_mismatch",
            "dispatch capability is not applicable to this company",
            context={
                "reason": "capability_company_not_applicable",
                "side": side,
                "step_id": step.step_id,
            },
        )
    if getattr(step, "service_id", None) is not None and step.service_id != svc.id:
        raise TaskError(
            "tool_contract_mismatch",
            "plan step service_id does not match catalog service",
            context={
                "reason": "service_id_mismatch",
                "side": side,
                "step_id": step.step_id,
            },
        )
    if (
        getattr(step, "capability_id", None) is not None
        and step.capability_id != cap.id
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "plan step capability_id does not match catalog capability",
            context={
                "reason": "capability_id_mismatch",
                "side": side,
                "step_id": step.step_id,
            },
        )

    return _ResolvedContract(
        service=svc,
        capability=cap,
        identity=ContractIdentity(
            adapter_id=svc.internal_adapter_id,
            adapter_version=svc.internal_adapter_version,
            internal_operation=cap.internal_operation,
            tool_contract_id=cap.tool_contract_id,
            tool_contract_version=cap.tool_contract_version,
            driver_kind=svc.driver_kind,
        ),
    )


def _require_source_policy(
    resolved: _ResolvedContract,
    *,
    step: Any,
    side: str,
) -> OutputSourcePolicy:
    policy = get_output_source_policy(resolved.identity)
    if policy is None:
        raise TaskError(
            "policy_denied",
            "capability is not authorized to issue StepOutput snapshots",
            context={
                "reason": "output_source_not_authorized",
                "side": side,
                "step_id": step.step_id,
            },
        )
    if step.call_role not in policy.allowed_call_roles:
        raise TaskError(
            "policy_denied",
            "step call_role is not authorized to issue StepOutput snapshots",
            context={
                "reason": "output_call_role_not_authorized",
                "side": side,
                "step_id": step.step_id,
                "call_role": step.call_role,
            },
        )
    return policy


def _validate_source_output_declarations(
    *,
    step: Any,
    resolved: _ResolvedContract,
    policy: OutputSourcePolicy,
    allowed_fields: Sequence[str],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Validate every declared output field against policy, schema, and scope."""
    output_schema_map: dict[str, dict[str, Any]] = {}
    classifications: dict[str, str] = {}
    decl = (
        resolved.capability.declaration
        if isinstance(resolved.capability.declaration, Mapping)
        else {}
    )
    root_out_schema = decl.get("output_schema")

    for field_name in sorted(dict.fromkeys(allowed_fields)):
        assert_safe_output_field_name(field_name, role="output_field")
        field_policy = policy.fields.get(field_name)
        if field_policy is None:
            raise TaskError(
                "policy_denied",
                f"output field '{field_name}' is not authorized by server policy",
                context={
                    "reason": "output_field_not_authorized",
                    "step_id": step.step_id,
                    "field": field_name,
                },
            )
        policy_schema = field_policy.schema_dict()
        check_schema_compatibility(
            root_out_schema,
            field_name=field_name,
            expected_schema=policy_schema,
            schema_label="output_schema",
            step_id=step.step_id,
        )
        validate_classification_allowed(
            field_policy.classification,
            resource_scope=step.resource_scope,
            declaration=decl,
            side="source",
            step_id=step.step_id,
        )
        output_schema_map[field_name] = policy_schema
        classifications[field_name] = field_policy.classification
    return output_schema_map, classifications


def _validate_transfer_edge(
    *,
    source_step: Any,
    target_step: Any,
    source_contract: _ResolvedContract,
    target_contract: _ResolvedContract,
    source_policy: OutputSourcePolicy,
    source_field: str,
    target_field: str,
) -> OutputTransferRule:
    """Validate bidirectional whitelist, transfer rule, schemas, and classifications."""
    assert_safe_output_field_name(source_field, role="output_field")
    assert_safe_output_field_name(target_field, role="input_field")

    if source_field not in (source_step.allowed_output_fields or ()):
        raise TaskError(
            "policy_denied",
            f"source step '{source_step.step_id}' does not declare output field '{source_field}'",
            context={
                "reason": "source_output_field_undeclared",
                "source_step": source_step.step_id,
                "output_field": source_field,
            },
        )
    if target_field not in (target_step.allowed_input_fields or ()):
        raise TaskError(
            "policy_denied",
            f"target step '{target_step.step_id}' does not declare input field '{target_field}'",
            context={
                "reason": "target_input_field_undeclared",
                "step_id": target_step.step_id,
                "input_field": target_field,
            },
        )
    field_policy = source_policy.fields.get(source_field)
    if field_policy is None:
        raise TaskError(
            "policy_denied",
            f"source output field '{source_field}' is not authorized by server policy",
            context={
                "reason": "output_field_not_authorized",
                "source_step": source_step.step_id,
                "output_field": source_field,
            },
        )
    rule = get_output_transfer_rule(
        source=source_contract.identity,
        source_field=source_field,
        target=target_contract.identity,
        target_field=target_field,
    )
    if rule is None:
        raise TaskError(
            "policy_denied",
            "cross-step output transfer is not authorized by server policy",
            context={
                "reason": "output_transfer_not_authorized",
                "source_step": source_step.step_id,
                "output_field": source_field,
                "target_step": target_step.step_id,
                "input_field": target_field,
            },
        )
    if rule.classification != field_policy.classification:
        raise TaskError(
            "data_classification_denied",
            "transfer rule classification does not match source field policy",
            context={
                "reason": "transfer_classification_mismatch",
                "source_step": source_step.step_id,
                "target_step": target_step.step_id,
                "field": source_field,
            },
        )
    rule_schema = rule.schema_dict()
    if payload_hash(rule_schema) != payload_hash(field_policy.schema_dict()):
        raise TaskError(
            "tool_contract_mismatch",
            "transfer rule schema does not match source field policy",
            context={
                "reason": "transfer_schema_mismatch",
                "source_step": source_step.step_id,
                "target_step": target_step.step_id,
                "field": source_field,
            },
        )

    src_decl = (
        source_contract.capability.declaration
        if isinstance(source_contract.capability.declaration, Mapping)
        else {}
    )
    tgt_decl = (
        target_contract.capability.declaration
        if isinstance(target_contract.capability.declaration, Mapping)
        else {}
    )
    check_schema_compatibility(
        src_decl.get("output_schema"),
        field_name=source_field,
        expected_schema=rule_schema,
        schema_label="output_schema",
        step_id=source_step.step_id,
    )
    check_schema_compatibility(
        tgt_decl.get("input_schema"),
        field_name=target_field,
        expected_schema=rule_schema,
        schema_label="input_schema",
        step_id=target_step.step_id,
    )
    validate_classification_allowed(
        rule.classification,
        resource_scope=source_step.resource_scope,
        declaration=src_decl,
        side="source",
        step_id=source_step.step_id,
    )
    validate_classification_allowed(
        rule.classification,
        resource_scope=target_step.resource_scope,
        declaration=tgt_decl,
        side="target",
        step_id=target_step.step_id,
    )
    return rule


def validate_output_edges(
    session: Session,
    *,
    company_id: int,
    steps: Sequence[Any],
) -> None:
    """Validate declared step outputs and cross-step references at submit time.

    Accepts ``canonical.ordered_steps`` (or persisted ``PlanStep`` rows).
    Steps with no ``allowed_output_fields`` and no cross-step references remain
    compatible without requiring an output policy.
    """
    if not _is_positive_int(company_id):
        raise TaskError(
            "required_input_missing",
            "company_id must be a positive integer",
            context={"field": "company_id"},
        )
    if not isinstance(steps, Sequence) or isinstance(steps, (str, bytes)):
        raise TaskError(
            "required_input_missing",
            "steps must be a sequence of plan steps",
            context={"field": "steps"},
        )

    steps_by_id: dict[str, Any] = {}
    seen_order: dict[str, int] = {}
    resolved_cache: dict[str, _ResolvedContract] = {}
    policy_cache: dict[str, OutputSourcePolicy] = {}

    def _contract_for(step: Any, *, side: str) -> _ResolvedContract:
        cached = resolved_cache.get(step.step_id)
        if cached is not None:
            return cached
        res = _resolve_published_contract(
            session, company_id=company_id, step=step, side=side
        )
        resolved_cache[step.step_id] = res
        return res

    def _source_policy_for(
        step: Any, resolved: _ResolvedContract, *, side: str
    ) -> OutputSourcePolicy:
        cached = policy_cache.get(step.step_id)
        if cached is not None:
            return cached
        pol = _require_source_policy(resolved, step=step, side=side)
        policy_cache[step.step_id] = pol
        return pol

    for idx, step in enumerate(steps):
        sid = step.step_id
        if sid in steps_by_id:
            raise TaskError(
                "task_idempotency_conflict",
                f"duplicate step_id '{sid}'",
                context={"reason": "duplicate_step", "step_id": sid},
            )
        steps_by_id[sid] = step
        seen_order[sid] = idx

    for idx, step in enumerate(steps):
        declared_outputs = list(step.allowed_output_fields or ())
        if declared_outputs:
            if len(declared_outputs) != len(set(declared_outputs)):
                raise TaskError(
                    "policy_denied",
                    "duplicate field in allowed_output_fields",
                    context={
                        "reason": "duplicate_output_field",
                        "step_id": step.step_id,
                    },
                )
            src_contract = _contract_for(step, side="source")
            src_policy = _source_policy_for(step, src_contract, side="source")
            _validate_source_output_declarations(
                step=step,
                resolved=src_contract,
                policy=src_policy,
                allowed_fields=declared_outputs,
            )

        refs = extract_output_references(step.argument_template)
        if not refs:
            continue

        direct_deps = set(step.depends_on or ())
        tgt_contract = _contract_for(step, side="target")
        for ref in refs:
            if ref.source_step not in direct_deps:
                raise TaskError(
                    "task_dependency_blocked",
                    "cross-step output reference must target a direct dependency",
                    context={
                        "reason": "output_ref_not_direct_dependency",
                        "step_id": step.step_id,
                        "source_step": ref.source_step,
                        "input_field": ref.input_field,
                    },
                )
            upstream = steps_by_id.get(ref.source_step)
            if upstream is None or seen_order[ref.source_step] >= idx:
                raise TaskError(
                    "task_dependency_blocked",
                    "cross-step output reference source step is missing or out of order",
                    context={
                        "reason": "output_ref_source_missing",
                        "step_id": step.step_id,
                        "source_step": ref.source_step,
                    },
                )
            src_contract = _contract_for(upstream, side="source")
            src_policy = _source_policy_for(upstream, src_contract, side="source")
            _validate_transfer_edge(
                source_step=upstream,
                target_step=step,
                source_contract=src_contract,
                target_contract=tgt_contract,
                source_policy=src_policy,
                source_field=ref.output_field,
                target_field=ref.input_field,
            )


def _assert_step_belongs_to_plan(plan: Plan, step: PlanStep) -> None:
    if (
        step.plan_row_id != plan.id
        or step.company_id != plan.company_id
        or step.request_id != plan.request_id
        or step.plan_id != plan.plan_id
        or step.revision != plan.revision
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "plan step does not belong to plan revision",
            context={
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "step_id": step.step_id,
            },
        )


def _verify_snapshot_bindings_and_hash(
    *,
    snapshot: Any,
    plan: Plan,
    upstream_step: PlanStep,
    source_policy: OutputSourcePolicy,
    expected_task_id: str,
    expected_field: str,
    expected_classification: str,
    expected_schema: Mapping[str, Any],
) -> Any:
    """Verify every immutable binding, hash, verifier, classification, and value type."""
    if (
        snapshot.company_id != plan.company_id
        or snapshot.request_id != plan.request_id
        or snapshot.plan_row_id != plan.id
        or snapshot.plan_id != plan.plan_id
        or snapshot.revision != plan.revision
        or snapshot.step_row_id != upstream_step.id
        or snapshot.step_id != upstream_step.step_id
        or snapshot.task_id != expected_task_id
        or snapshot.requester_principal_id != plan.requester_principal_id
        or snapshot.plan_hash != plan.plan_hash
        or not tool_contract_hash_matches(
            snapshot.tool_contract_hash, upstream_step.tool_contract_hash
        )
        or not isinstance(snapshot.call_id, str)
        or not _CALL_ID_RE.fullmatch(snapshot.call_id)
        or not isinstance(snapshot.result_ref, str)
        or not snapshot.result_ref.strip()
        or snapshot.verifier_id != source_policy.verifier_id
        or snapshot.verifier_version != source_policy.verifier_version
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "StepOutput bindings do not match upstream plan step",
            context={
                "reason": "step_output_binding_mismatch",
                "plan_id": plan.plan_id,
                "revision": plan.revision,
                "source_step": upstream_step.step_id,
            },
        )
    evidence_refs = list(snapshot.evidence_refs or ())
    if (
        not evidence_refs
        or any(
            not isinstance(ref, str)
            or not ref.strip()
            or ref.lower().startswith(TEST_DOUBLE_EVIDENCE_PREFIX)
            for ref in evidence_refs
        )
        or not any(ref in source_policy.allowed_evidence_refs for ref in evidence_refs)
    ):
        raise TaskError(
            "evidence_missing",
            "StepOutput contains invalid or unauthorized evidence_refs",
            context={
                "reason": "step_output_evidence_invalid",
                "source_step": upstream_step.step_id,
            },
        )
    if (
        not isinstance(snapshot.values_json, Mapping)
        or not isinstance(snapshot.output_schema, Mapping)
        or not isinstance(snapshot.classifications, Mapping)
    ):
        raise TaskError(
            "payload_hash_mismatch",
            "StepOutput JSON payload is malformed",
            context={
                "reason": "step_output_malformed",
                "source_step": upstream_step.step_id,
            },
        )
    recomputed = compute_step_output_hash(
        company_id=snapshot.company_id,
        request_id=snapshot.request_id,
        plan_row_id=snapshot.plan_row_id,
        step_row_id=snapshot.step_row_id,
        plan_id=snapshot.plan_id,
        revision=snapshot.revision,
        step_id=snapshot.step_id,
        task_id=snapshot.task_id,
        call_id=snapshot.call_id,
        requester_principal_id=snapshot.requester_principal_id,
        plan_hash=snapshot.plan_hash,
        tool_contract_hash=snapshot.tool_contract_hash,
        verifier_id=snapshot.verifier_id,
        verifier_version=snapshot.verifier_version,
        result_ref=snapshot.result_ref,
        evidence_refs=evidence_refs,
        output_schema=snapshot.output_schema,
        classifications=snapshot.classifications,
        values_json=snapshot.values_json,
    )
    if snapshot.output_hash != recomputed:
        raise TaskError(
            "payload_hash_mismatch",
            "StepOutput hash verification failed",
            context={
                "reason": "step_output_hash_mismatch",
                "source_step": upstream_step.step_id,
            },
        )
    if (
        expected_field not in snapshot.values_json
        or expected_field not in snapshot.classifications
        or expected_field not in snapshot.output_schema
    ):
        raise TaskError(
            "policy_denied",
            f"StepOutput does not contain field '{expected_field}'",
            context={
                "reason": "step_output_field_missing",
                "source_step": upstream_step.step_id,
                "output_field": expected_field,
            },
        )
    if snapshot.classifications[expected_field] != expected_classification:
        raise TaskError(
            "data_classification_denied",
            "StepOutput field classification does not match server policy",
            context={
                "reason": "step_output_classification_mismatch",
                "source_step": upstream_step.step_id,
                "output_field": expected_field,
            },
        )
    if payload_hash(dict(snapshot.output_schema[expected_field])) != payload_hash(
        dict(expected_schema)
    ):
        raise TaskError(
            "tool_contract_mismatch",
            "StepOutput field schema does not match server policy",
            context={
                "reason": "step_output_schema_mismatch",
                "source_step": upstream_step.step_id,
                "output_field": expected_field,
            },
        )
    value = snapshot.values_json[expected_field]
    validate_value_against_schema(
        value,
        expected_schema,
        field_name=expected_field,
        step_id=upstream_step.step_id,
    )
    return copy.deepcopy(value)


def resolve_plan_inputs(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Resolve final business inputs strictly from immutable ``StepOutput`` snapshots.

    Returns ``(business_inputs, ref_metadata_list)`` sorted by target field
    name.  When ``step.argument_template`` has no cross-step references,
    returns a deep copy of the original template and an empty list.
    Performs only unlocked reads (never locks upper tables or issues network I/O).
    """
    _assert_step_belongs_to_plan(plan, step)
    refs = extract_output_references(step.argument_template)
    resolved_args = copy.deepcopy(dict(step.argument_template))
    if not refs:
        return resolved_args, []

    step_output_cls = _step_output_model()
    direct_deps = set(step.depends_on or ())
    tgt_contract = _resolve_published_contract(
        session, company_id=plan.company_id, step=step, side="target"
    )

    ref_meta: list[dict[str, Any]] = []
    for ref in refs:
        if ref.source_step not in direct_deps:
            raise TaskError(
                "task_dependency_blocked",
                "cross-step output reference must target a direct dependency",
                context={
                    "reason": "output_ref_not_direct_dependency",
                    "step_id": step.step_id,
                    "source_step": ref.source_step,
                    "input_field": ref.input_field,
                },
            )
        upstream_step = session.scalar(
            select(PlanStep)
            .where(
                PlanStep.plan_row_id == plan.id,
                PlanStep.company_id == plan.company_id,
                PlanStep.request_id == plan.request_id,
                PlanStep.plan_id == plan.plan_id,
                PlanStep.revision == plan.revision,
                PlanStep.step_id == ref.source_step,
            )
            .execution_options(populate_existing=True)
        )
        if upstream_step is None or upstream_step.id == step.id:
            raise TaskError(
                "task_dependency_blocked",
                "upstream plan step not found in the same plan revision",
                context={
                    "reason": "output_ref_source_missing",
                    "step_id": step.step_id,
                    "source_step": ref.source_step,
                },
            )

        src_contract = _resolve_published_contract(
            session, company_id=plan.company_id, step=upstream_step, side="source"
        )
        src_policy = _require_source_policy(
            src_contract, step=upstream_step, side="source"
        )
        rule = _validate_transfer_edge(
            source_step=upstream_step,
            target_step=step,
            source_contract=src_contract,
            target_contract=tgt_contract,
            source_policy=src_policy,
            source_field=ref.output_field,
            target_field=ref.input_field,
        )

        # Unlocked reads of active binding and succeeded upstream task.
        upstream_binding = session.scalar(
            select(PlanStepTask)
            .where(
                PlanStepTask.step_row_id == upstream_step.id,
                PlanStepTask.binding_status == "active",
            )
            .execution_options(populate_existing=True)
        )
        if (
            upstream_binding is None
            or upstream_binding.company_id != plan.company_id
            or upstream_binding.request_id != plan.request_id
            or upstream_binding.plan_row_id != plan.id
            or upstream_binding.plan_id != plan.plan_id
            or upstream_binding.revision != plan.revision
            or upstream_binding.step_id != upstream_step.step_id
        ):
            raise TaskError(
                "task_dependency_blocked",
                "upstream step has no active matching task binding",
                context={
                    "reason": "upstream_binding_missing",
                    "source_step": upstream_step.step_id,
                },
            )
        upstream_task_row = session.execute(
            select(Task.task_id, Task.company_id, Task.state, Task.requester_principal_id)
            .where(Task.task_id == upstream_binding.task_id)
            .execution_options(populate_existing=True)
        ).one_or_none()
        if (
            upstream_task_row is None
            or upstream_task_row.company_id != plan.company_id
            or upstream_task_row.state != "succeeded"
            or upstream_task_row.requester_principal_id != plan.requester_principal_id
        ):
            raise TaskError(
                "task_dependency_blocked",
                "upstream task has not succeeded with matching ownership",
                context={
                    "reason": "upstream_task_not_succeeded",
                    "source_step": upstream_step.step_id,
                },
            )

        snapshot = session.scalar(
            select(step_output_cls)
            .where(step_output_cls.step_row_id == upstream_step.id)
            .execution_options(populate_existing=True)
        )
        if snapshot is None:
            raise TaskError(
                "task_dependency_blocked",
                "upstream StepOutput snapshot is missing",
                context={
                    "reason": "step_output_missing",
                    "source_step": upstream_step.step_id,
                },
            )

        rule_schema = rule.schema_dict()
        value = _verify_snapshot_bindings_and_hash(
            snapshot=snapshot,
            plan=plan,
            upstream_step=upstream_step,
            source_policy=src_policy,
            expected_task_id=upstream_binding.task_id,
            expected_field=ref.output_field,
            expected_classification=rule.classification,
            expected_schema=rule_schema,
        )
        resolved_args[ref.input_field] = value
        ref_meta.append(
            {
                "input_field": ref.input_field,
                "source_step": ref.source_step,
                "output_field": ref.output_field,
                "output_hash": snapshot.output_hash,
                "call_id": snapshot.call_id,
            }
        )

    return resolved_args, ref_meta


def _verify_task_verification_evidence(
    *,
    task: Task,
    attempt: TaskAttempt,
    policy: OutputSourcePolicy,
    step_id: str,
) -> tuple[str, tuple[str, ...]]:
    """Verify non-test-double, non-unknown passed verification evidence."""
    result_doc = task.result if isinstance(task.result, Mapping) else {}
    if result_doc.get("is_test_double") is True:
        raise TaskError(
            "evidence_missing",
            "test_double executions cannot issue StepOutput snapshots",
            context={"reason": "test_double_output_forbidden", "step_id": step_id},
        )
    if result_doc.get("evidence_provenance") == "test_double":
        raise TaskError(
            "evidence_missing",
            "test_double provenance cannot issue StepOutput snapshots",
            context={"reason": "test_double_output_forbidden", "step_id": step_id},
        )
    outcome_cat = result_doc.get("outcome_category")
    if outcome_cat not in _LIVE_OUTCOME_VALUES:
        raise TaskError(
            "task_guard_rejected",
            "only VERIFIED or REPORTED_SUCCESS outcomes may issue StepOutput snapshots",
            context={
                "reason": "outcome_category_not_verifiable",
                "step_id": step_id,
            },
        )
    if result_doc.get("all_criteria_passed") is not True:
        raise TaskError(
            "evidence_missing",
            "all completion criteria must pass before issuing StepOutput",
            context={"reason": "criteria_not_all_passed", "step_id": step_id},
        )

    verification_doc = result_doc.get("verification")
    if (
        not isinstance(verification_doc, Mapping)
        or verification_doc.get("result") != "passed"
        or verification_doc.get("verifier_id") != policy.verifier_id
    ):
        raise TaskError(
            "evidence_missing",
            "task verification record does not match authorized verifier",
            context={"reason": "verifier_mismatch", "step_id": step_id},
        )

    result_ref = result_doc.get("result_ref")
    if (
        not isinstance(result_ref, str)
        or not result_ref.strip()
        or attempt.result_ref != result_ref
    ):
        raise TaskError(
            "evidence_missing",
            "task result_ref does not match succeeded attempt result_ref",
            context={"reason": "result_ref_mismatch", "step_id": step_id},
        )

    raw_evidence = verification_doc.get("evidence_refs")
    if not isinstance(raw_evidence, (list, tuple)) or not raw_evidence:
        raise TaskError(
            "evidence_missing",
            "verification evidence_refs must be a non-empty list",
            context={"reason": "evidence_refs_missing", "step_id": step_id},
        )
    evidence_refs = tuple(str(r) for r in raw_evidence)
    if any(
        not isinstance(r, str)
        or not r.strip()
        or r.lower().startswith(TEST_DOUBLE_EVIDENCE_PREFIX)
        for r in raw_evidence
    ):
        raise TaskError(
            "evidence_missing",
            "invalid or test_double evidence_ref cannot issue StepOutput",
            context={"reason": "evidence_ref_invalid", "step_id": step_id},
        )

    # Confirm the goal criterion binds the exact authorized verifier version & evidence.
    goal_doc = task.goal if isinstance(task.goal, Mapping) else {}
    criteria = goal_doc.get("completion_criteria")
    matched_criterion = False
    if isinstance(criteria, (list, tuple)):
        for crit in criteria:
            if not isinstance(crit, Mapping):
                continue
            verifier = crit.get("verifier")
            if not isinstance(verifier, Mapping):
                continue
            if (
                verifier.get("verifier_id") == policy.verifier_id
                and verifier.get("version") == policy.verifier_version
                and crit.get("expected") == "passed"
                and crit.get("evidence_ref") in policy.allowed_evidence_refs
                and crit.get("evidence_ref") in evidence_refs
            ):
                matched_criterion = True
                break
    if not matched_criterion:
        raise TaskError(
            "evidence_missing",
            "task completion criterion does not match authorized verifier version",
            context={"reason": "verifier_version_mismatch", "step_id": step_id},
        )

    return result_ref, evidence_refs


def _assert_existing_snapshot_matches(
    *,
    existing: Any,
    expected: Mapping[str, Any],
) -> None:
    """Allow idempotent re-entry ONLY when every immutable snapshot field matches."""
    fields = (
        "company_id",
        "request_id",
        "plan_row_id",
        "step_row_id",
        "plan_id",
        "revision",
        "step_id",
        "task_id",
        "call_id",
        "requester_principal_id",
        "plan_hash",
        "tool_contract_hash",
        "verifier_id",
        "verifier_version",
        "result_ref",
        "evidence_refs",
        "output_schema",
        "classifications",
        "values_json",
        "output_hash",
    )
    for key in fields:
        actual_val = getattr(existing, key)
        exp_val = expected[key]
        if key == "evidence_refs":
            if list(actual_val or ()) != list(exp_val):
                raise TaskError(
                    "task_idempotency_conflict",
                    "existing StepOutput conflicts with newly verified snapshot",
                    context={"reason": "step_output_snapshot_conflict", "field": key},
                )
        elif key in {"output_schema", "classifications", "values_json"}:
            if payload_hash(dict(actual_val or {})) != payload_hash(dict(exp_val)):
                raise TaskError(
                    "task_idempotency_conflict",
                    "existing StepOutput conflicts with newly verified snapshot",
                    context={"reason": "step_output_snapshot_conflict", "field": key},
                )
        elif actual_val != exp_val:
            raise TaskError(
                "task_idempotency_conflict",
                "existing StepOutput conflicts with newly verified snapshot",
                context={"reason": "step_output_snapshot_conflict", "field": key},
            )


def issue_step_output(
    session: Session,
    *,
    plan: Plan,
    step: PlanStep,
    task: Task,
    call_id: str,
    now: datetime | None = None,
) -> Any | None:
    """Issue an immutable ``StepOutput`` snapshot after ``complete_task``.

    Returns ``None`` when ``step.allowed_output_fields`` is empty (compatible
    with existing output-free steps).  Otherwise independently verifies DB
    facts, bindings, attempt, verification evidence, billed ledger call, and
    business writer slot; NEVER reads ``task.result["adapter_output"]``.
    """
    _assert_step_belongs_to_plan(plan, step)
    raw_declared = list(step.allowed_output_fields or ())
    if not raw_declared:
        return None
    if len(raw_declared) != len(set(raw_declared)):
        raise TaskError(
            "policy_denied",
            "duplicate field in allowed_output_fields",
            context={
                "reason": "duplicate_output_field",
                "step_id": step.step_id,
            },
        )
    declared_outputs = tuple(sorted(raw_declared))

    if not isinstance(call_id, str) or not _CALL_ID_RE.fullmatch(call_id):
        raise TaskError(
            "task_guard_rejected",
            "call_id format is invalid",
            context={"reason": "invalid_call_id", "step_id": step.step_id},
        )
    if (
        task.company_id != plan.company_id
        or task.requester_principal_id != plan.requester_principal_id
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task company or requester does not match plan",
            context={"reason": "task_plan_mismatch", "step_id": step.step_id},
        )
    if task.state != "succeeded" or task.attempt < 1:
        raise TaskError(
            "task_guard_rejected",
            "StepOutput can only be issued for a succeeded task with attempt >= 1",
            context={"reason": "task_not_succeeded", "step_id": step.step_id},
        )

    binding = session.scalar(
        select(PlanStepTask)
        .where(
            PlanStepTask.task_id == task.task_id,
            PlanStepTask.step_row_id == step.id,
        )
        .execution_options(populate_existing=True)
    )
    if (
        binding is None
        or binding.binding_status != "active"
        or binding.company_id != plan.company_id
        or binding.request_id != plan.request_id
        or binding.plan_row_id != plan.id
        or binding.plan_id != plan.plan_id
        or binding.revision != plan.revision
        or binding.step_id != step.step_id
        or binding.call_role != step.call_role
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "task is not actively bound to this plan step",
            context={"reason": "plan_step_binding_mismatch", "step_id": step.step_id},
        )

    src_contract = _resolve_published_contract(
        session, company_id=plan.company_id, step=step, side="source"
    )
    src_policy = _require_source_policy(src_contract, step=step, side="source")
    output_schema_map, classifications = _validate_source_output_declarations(
        step=step,
        resolved=src_contract,
        policy=src_policy,
        allowed_fields=declared_outputs,
    )

    # Verify billed call in plan_budget_ledger.
    ledger = session.scalar(
        select(PlanBudgetLedger)
        .where(PlanBudgetLedger.call_id == call_id)
        .execution_options(populate_existing=True)
    )
    if (
        ledger is None
        or ledger.company_id != plan.company_id
        or ledger.request_id != plan.request_id
        or ledger.plan_row_id != plan.id
        or ledger.plan_id != plan.plan_id
        or ledger.revision != plan.revision
        or ledger.step_row_id != step.id
        or ledger.step_id != step.step_id
        or ledger.task_id != task.task_id
        or ledger.call_role != step.call_role
        or ledger.attempt != task.attempt
    ):
        raise TaskError(
            "grant_scope_mismatch",
            "call_id is not bound to this plan step attempt in plan_budget_ledger",
            context={"reason": "ledger_call_binding_mismatch", "step_id": step.step_id},
        )

    # Verify succeeded attempt bound to this exact call_id.
    attempt = session.scalar(
        select(TaskAttempt)
        .where(
            TaskAttempt.task_id == task.task_id,
            TaskAttempt.attempt_number == task.attempt,
        )
        .execution_options(populate_existing=True)
    )
    if (
        attempt is None
        or attempt.state != "succeeded"
        or attempt.ended_at is None
        or not attempt.stop_confirmed
        or attempt.call_id != call_id
    ):
        raise TaskError(
            "evidence_missing",
            "succeeded TaskAttempt matching call_id is missing",
            context={"reason": "attempt_binding_mismatch", "step_id": step.step_id},
        )

    # Verify business writer binding for side-effect call roles.
    if step.call_role in SIDE_EFFECT_CALL_ROLES:
        op_link = session.scalar(
            select(BusinessOperationTask)
            .where(BusinessOperationTask.task_id == task.task_id)
            .execution_options(populate_existing=True)
        )
        if (
            op_link is None
            or op_link.company_id != plan.company_id
            or op_link.call_role != step.call_role
            or (op_link.request_id is not None and op_link.request_id != plan.request_id)
            or (step.operation_id is not None and op_link.operation_id != step.operation_id)
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "task is missing matching BusinessOperationTask binding",
                context={"reason": "operation_link_mismatch", "step_id": step.step_id},
            )
        op_row = session.get(
            BusinessOperation, op_link.operation_id, populate_existing=True
        )
        if (
            op_row is None
            or op_row.company_id != plan.company_id
            or op_row.service_id != src_contract.service.id
            or op_row.active_writer_task_id != task.task_id
            or op_row.status not in {"in_flight", "succeeded"}
            or (
                step.operation_key is not None
                and op_row.operation_key != step.operation_key
            )
            or (
                step.operation_fingerprint is not None
                and op_row.operation_fingerprint != step.operation_fingerprint
            )
        ):
            raise TaskError(
                "grant_scope_mismatch",
                "task does not hold the verified BusinessOperation writer binding",
                context={"reason": "operation_writer_mismatch", "step_id": step.step_id},
            )

    result_ref, evidence_refs = _verify_task_verification_evidence(
        task=task,
        attempt=attempt,
        policy=src_policy,
        step_id=step.step_id,
    )

    # Independently extract & verify business facts (never reads adapter_output).
    extracted = src_policy.extract_facts(
        session, plan, step, task, result_ref, declared_outputs
    )
    if set(extracted.keys()) != set(declared_outputs):
        raise TaskError(
            "policy_denied",
            "fact verifier output keys do not match declared output fields",
            context={"reason": "verified_output_keys_mismatch", "step_id": step.step_id},
        )
    values_json: dict[str, Any] = {}
    for field_name in declared_outputs:
        val = extracted[field_name]
        validate_value_against_schema(
            val,
            output_schema_map[field_name],
            field_name=field_name,
            step_id=step.step_id,
        )
        values_json[field_name] = val

    output_hash = compute_step_output_hash(
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_row_id=plan.id,
        step_row_id=step.id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=step.step_id,
        task_id=task.task_id,
        call_id=call_id,
        requester_principal_id=plan.requester_principal_id,
        plan_hash=plan.plan_hash,
        tool_contract_hash=step.tool_contract_hash,
        verifier_id=src_policy.verifier_id,
        verifier_version=src_policy.verifier_version,
        result_ref=result_ref,
        evidence_refs=evidence_refs,
        output_schema=output_schema_map,
        classifications=classifications,
        values_json=values_json,
    )

    expected_doc: dict[str, Any] = {
        "company_id": plan.company_id,
        "request_id": plan.request_id,
        "plan_row_id": plan.id,
        "step_row_id": step.id,
        "plan_id": plan.plan_id,
        "revision": plan.revision,
        "step_id": step.step_id,
        "task_id": task.task_id,
        "call_id": call_id,
        "requester_principal_id": plan.requester_principal_id,
        "plan_hash": plan.plan_hash,
        "tool_contract_hash": step.tool_contract_hash,
        "verifier_id": src_policy.verifier_id,
        "verifier_version": src_policy.verifier_version,
        "result_ref": result_ref,
        "evidence_refs": list(evidence_refs),
        "output_schema": output_schema_map,
        "classifications": classifications,
        "values_json": values_json,
        "output_hash": output_hash,
    }

    step_output_cls = _step_output_model()
    existing_by_step = session.scalar(
        select(step_output_cls)
        .where(step_output_cls.step_row_id == step.id)
        .execution_options(populate_existing=True)
    )
    existing_by_task = session.scalar(
        select(step_output_cls)
        .where(step_output_cls.task_id == task.task_id)
        .execution_options(populate_existing=True)
    )
    existing = existing_by_step if existing_by_step is not None else existing_by_task
    if existing is not None:
        if (
            existing_by_step is not None
            and existing_by_task is not None
            and existing_by_step.id != existing_by_task.id
        ):
            raise TaskError(
                "task_idempotency_conflict",
                "conflicting StepOutput rows exist for step and task",
                context={
                    "reason": "step_output_snapshot_conflict",
                    "step_id": step.step_id,
                },
            )
        _assert_existing_snapshot_matches(existing=existing, expected=expected_doc)
        return existing

    snapshot = step_output_cls(**expected_doc, created_at=_utcnow(now))
    try:
        with session.begin_nested():
            session.add(snapshot)
            session.flush()
    except IntegrityError as exc:
        reread = session.scalar(
            select(step_output_cls)
            .where(step_output_cls.step_row_id == step.id)
            .execution_options(populate_existing=True)
        )
        if reread is None:
            reread = session.scalar(
                select(step_output_cls)
                .where(step_output_cls.task_id == task.task_id)
                .execution_options(populate_existing=True)
            )
        if reread is None:
            raise TaskError(
                "task_idempotency_conflict",
                "StepOutput insert conflicted without readable snapshot",
                context={
                    "reason": "step_output_snapshot_conflict",
                    "step_id": step.step_id,
                },
            ) from exc
        _assert_existing_snapshot_matches(existing=reread, expected=expected_doc)
        return reread
    return snapshot
