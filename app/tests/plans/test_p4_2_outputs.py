"""Unit and real-PostgreSQL policy/edge tests for P4-2 (#200) ``StepOutput`` primitives.

Covers:
1. Pure policy helpers in :mod:`app.plans.output_policy` (safe/forbidden field
   names, top-level exact ref extraction, schema compatibility, strict value
   type checks, classification checks, policy lookup, canonical ``output_hash``).
2. Real-PostgreSQL :func:`app.plans.outputs.validate_output_edges` positive and
   negative cases (published status, company applicability, hash drift,
   unauthorized adapter/operation/contract/transfer/field/call_role,
   bidirectional whitelist, direct dependency, schemas, classifications,
   malformed/nested/template refs, and compatibility for output-free steps).
3. Real-PostgreSQL independent fact verification for
   ``internal.reimbursement@1.0.0`` (``ExpenseClaim`` / ``Employee`` /
   ``ExpenseLine`` / ``ExpenseCategory`` / ``CostCenter`` / ``total_amount``),
   proving ``task.result["adapter_output"]`` is never used.
4. Early fail-closed guards and no-ref / no-output compatibility for
   :func:`app.plans.outputs.resolve_plan_inputs` and
   :func:`app.plans.outputs.issue_step_output`.

Live ``StepOutput`` persistence/idempotency/resolution end-to-end tests are
added in the next step alongside ``app.plans.models.StepOutput`` and migration
``0027``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime
from decimal import Decimal
from types import SimpleNamespace
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.dispatch.assembly import assemble_finance_test_double
from app.dispatch.catalog import (
    DispatchCapability,
    DispatchService,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    suspend_capability,
    verify_capability,
    verify_service,
)
from app.dispatch.fakes.finance import (
    FAKE_FINANCE_ADAPTER_ID,
    FAKE_FINANCE_ADAPTER_VERSION,
)
from app.dispatch.registry import (
    ConnectorRegistry,
    default_connector_registry,
    scoped_connector_registry,
)
from app.expense.models import CostCenter, ExpenseCategory, ExpenseClaim, ExpenseLine
from app.governance.policies import payload_hash
from app.governance.principal import principal_ref
from app.plans.dag import PlanStepSpec
from app.plans.output_policy import (
    ContractIdentity,
    assert_safe_output_field_name,
    check_schema_compatibility,
    compute_step_output_hash,
    extract_output_references,
    get_output_source_policy,
    get_output_transfer_rule,
    validate_classification_allowed,
    validate_value_against_schema,
)
from app.plans.outputs import (
    issue_step_output,
    resolve_plan_inputs,
    validate_output_edges,
)
from app.tasks.errors import TaskError
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import capability_declaration
from app.tests.governance.helpers import Org, make_org

REIMB_SERVICE_KEY = "internal_reimbursement"
REIMB_CREATE_CONTRACT = "reimbursement.claim.create_and_submit"
REIMB_READ_CONTRACT = "reimbursement.claim.read"
CONTRACT_VERSION = "1.0.0"
REIMB_CONNECTOR_ID = f"conn_{REIMB_SERVICE_KEY}"

FINANCE_SERVICE_KEY = "fake_finance"
FINANCE_CONTRACT_ID = "finance.voucher_draft.create"
FINANCE_CONNECTOR_ID = f"conn_{FINANCE_SERVICE_KEY}"

_POS_INT_SCHEMA = {"type": "integer", "minimum": 1}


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


def _utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _scope(
    connector_id: str = REIMB_CONNECTOR_ID,
    *,
    classifications: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "scope_type": "connector",
        "resource_ids": [],
        "connector_ids": [connector_id],
        "exclude_resource_ids": [],
        "data_classifications": classifications or ["internal"],
    }


def _reimb_output_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "claim_id": {"type": "integer", "minimum": 1},
            "status": {"type": "string"},
        },
        "required": ["claim_id", "status"],
        "additionalProperties": False,
    }


def _reimb_create_input_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "currency": {"type": "string"},
            "lines": {"type": "array"},
        },
        "required": ["currency", "lines"],
        "additionalProperties": False,
    }


def _reimb_read_input_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"claim_id": {"type": "integer", "minimum": 1}},
        "required": ["claim_id"],
        "additionalProperties": False,
    }


def _step_spec(
    step_id: str,
    *,
    service_key: str = REIMB_SERVICE_KEY,
    tool_contract_id: str = REIMB_CREATE_CONTRACT,
    tool_contract_version: str = CONTRACT_VERSION,
    tool_contract_hash: str,
    call_role: str = "primary_write",
    depends_on: tuple[str, ...] = (),
    resource_scope: dict[str, Any] | None = None,
    argument_template: dict[str, Any] | None = None,
    allowed_input_fields: tuple[str, ...] = (),
    allowed_output_fields: tuple[str, ...] = (),
) -> PlanStepSpec:
    return PlanStepSpec(
        step_id=step_id,
        action_id=tool_contract_id,
        call_role=call_role,
        service_key=service_key,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        tool_contract_hash=tool_contract_hash,
        depends_on=depends_on,
        resource_scope=_scope() if resource_scope is None else resource_scope,
        argument_template={} if argument_template is None else argument_template,
        allowed_input_fields=allowed_input_fields,
        allowed_output_fields=allowed_output_fields,
        completion_condition={"completion_criteria": []},
    )


def _register_and_publish_service(
    session: Session,
    *,
    company_id: int,
    admin_id: int,
    service_key: str,
    adapter_id: str,
    adapter_version: str,
    registry: ConnectorRegistry,
) -> DispatchService:
    svc = register_service(
        session,
        {
            "service_key": service_key,
            "name": f"Service {service_key}",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": adapter_id,
            "internal_adapter_version": adapter_version,
            "auth_mode": "none",
        },
        actor_id=admin_id,
        registry=registry,
    )
    svc = verify_service(session, svc.id, actor_id=admin_id, registry=registry)
    return publish_service(
        session,
        svc.id,
        approver_employee_id=admin_id,
        company_ids=[company_id],
        expected_contract_hash=svc.contract_hash,
    )


def _register_and_publish_capability(
    session: Session,
    *,
    svc: DispatchService,
    company_id: int,
    admin_id: int,
    tool_contract_id: str,
    tool_contract_version: str = CONTRACT_VERSION,
    internal_operation: str,
    input_schema: dict[str, Any],
    output_schema: dict[str, Any],
    required_permissions: list[str],
    registry: ConnectorRegistry,
    extra_decl: dict[str, Any] | None = None,
) -> DispatchCapability:
    decl = capability_declaration(
        internal_operation=internal_operation,
        input_schema=input_schema,
        output_schema=output_schema,
        risk={"level": "medium", "side_effects": ["write"]},
        confirmation_policy="confirm_and_approve",
        required_permissions=required_permissions,
    )
    decl.pop("request_template", None)
    if extra_decl:
        decl.update(extra_decl)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        declaration=decl,
        actor_id=admin_id,
        registry=registry,
    )
    cap = verify_capability(session, cap.id, actor_id=admin_id, registry=registry)
    return publish_capability(
        session,
        cap.id,
        approver_employee_id=admin_id,
        company_ids=[company_id],
        expected_contract_hash=cap.tool_contract_hash,
    )


def _setup_reimb_catalog(
    session: Session,
    *,
    create_output_schema: dict[str, Any] | None = None,
    read_input_schema: dict[str, Any] | None = None,
    cap_company_ids: tuple[int, int] | None = None,
) -> dict[str, Any]:
    org = make_org(session)
    reg = default_connector_registry()
    svc = _register_and_publish_service(
        session,
        company_id=org.company.id,
        admin_id=org.admin.id,
        service_key=REIMB_SERVICE_KEY,
        adapter_id="internal.reimbursement",
        adapter_version="1.0.0",
        registry=reg,
    )
    src_cid = cap_company_ids[0] if cap_company_ids else org.company.id
    tgt_cid = cap_company_ids[1] if cap_company_ids else org.company.id
    create_cap = _register_and_publish_capability(
        session,
        svc=svc,
        company_id=src_cid,
        admin_id=org.admin.id,
        tool_contract_id=REIMB_CREATE_CONTRACT,
        internal_operation="claim.create_and_submit",
        input_schema=_reimb_create_input_schema(),
        output_schema=create_output_schema or _reimb_output_schema(),
        required_permissions=["expense_claim/create/own", "expense_claim/submit/own"],
        registry=reg,
    )
    read_cap = _register_and_publish_capability(
        session,
        svc=svc,
        company_id=tgt_cid,
        admin_id=org.admin.id,
        tool_contract_id=REIMB_READ_CONTRACT,
        internal_operation="claim.read",
        input_schema=read_input_schema or _reimb_read_input_schema(),
        output_schema={"type": "object", "properties": {"status": {"type": "string"}}},
        required_permissions=["expense_claim/read/own"],
        registry=reg,
    )
    session.commit()
    return {"org": org, "svc": svc, "create_cap": create_cap, "read_cap": read_cap}


def _reimb_pair(
    create_cap: DispatchCapability,
    read_cap: DispatchCapability,
    *,
    src_scope: dict[str, Any] | None = None,
    tgt_scope: dict[str, Any] | None = None,
    src_outputs: tuple[str, ...] = ("claim_id",),
    tgt_inputs: tuple[str, ...] = ("claim_id",),
    tgt_deps: tuple[str, ...] = ("step_write",),
    tgt_args: dict[str, Any] | None = None,
    src_role: str = "primary_write",
) -> tuple[PlanStepSpec, PlanStepSpec]:
    s1 = _step_spec(
        "step_write",
        tool_contract_id=REIMB_CREATE_CONTRACT,
        tool_contract_hash=create_cap.tool_contract_hash,
        call_role=src_role,
        resource_scope=src_scope,
        argument_template={"currency": "CNY", "lines": []},
        allowed_output_fields=src_outputs,
    )
    s2 = _step_spec(
        "step_read",
        tool_contract_id=REIMB_READ_CONTRACT,
        tool_contract_hash=read_cap.tool_contract_hash,
        call_role="verify_readback",
        depends_on=tgt_deps,
        resource_scope=tgt_scope,
        argument_template=(
            {"claim_id": {"source_step": "step_write", "output_field": "claim_id"}}
            if tgt_args is None
            else tgt_args
        ),
        allowed_input_fields=tgt_inputs,
    )
    return (s1, s2)


# ---------------------------------------------------------------------------
# 1. Pure output_policy tests (no DB)
# ---------------------------------------------------------------------------


def test_output_policy_registry_only_allows_first_real_path() -> None:
    src = ContractIdentity(
        adapter_id="internal.reimbursement",
        adapter_version="1.0.0",
        internal_operation="claim.create_and_submit",
        tool_contract_id=REIMB_CREATE_CONTRACT,
        tool_contract_version="1.0.0",
    )
    tgt = ContractIdentity(
        adapter_id="internal.reimbursement",
        adapter_version="1.0.0",
        internal_operation="claim.read",
        tool_contract_id=REIMB_READ_CONTRACT,
        tool_contract_version="1.0.0",
    )
    src_policy = get_output_source_policy(src)
    assert src_policy is not None
    assert src_policy.verifier_id == "ver_hub_in_process"
    assert src_policy.verifier_version == "1.0.0"
    assert set(src_policy.fields.keys()) == {"claim_id"}
    assert src_policy.fields["claim_id"].classification == "internal"
    assert src_policy.fields["claim_id"].schema_dict() == _POS_INT_SCHEMA

    rule = get_output_transfer_rule(
        source=src, source_field="claim_id", target=tgt, target_field="claim_id"
    )
    assert rule is not None
    assert rule.classification == "internal"

    # Unauthorized combinations fail closed to None.
    assert get_output_source_policy(tgt) is None
    assert (
        get_output_transfer_rule(
            source=tgt, source_field="claim_id", target=src, target_field="claim_id"
        )
        is None
    )
    assert (
        get_output_transfer_rule(
            source=src, source_field="claim_no", target=tgt, target_field="claim_id"
        )
        is None
    )
    other_ver = ContractIdentity(
        adapter_id="internal.reimbursement",
        adapter_version="2.0.0",
        internal_operation="claim.create_and_submit",
        tool_contract_id=REIMB_CREATE_CONTRACT,
        tool_contract_version="1.0.0",
    )
    assert get_output_source_policy(other_ver) is None


@pytest.mark.parametrize(
    "bad_name",
    [
        "token",
        "access_token",
        "access-token",
        "secret",
        "password",
        "headers",
        "endpoint",
        "approval_url",
        "presigned_url",
        "approver_employee_id",
        "requester_principal_id",
        "company_id",
        "tool_name",
        "toolName",
        "capability",
        "plan_hash",
        "adapter_output",
        "raw_response",
        "source_step",
        "$ref",
        "keys",
        "",
        "1bad",
    ],
)
def test_assert_safe_output_field_name_rejects_sensitive_and_control_fields(
    bad_name: str,
) -> None:
    with pytest.raises(TaskError) as exc:
        assert_safe_output_field_name(bad_name)
    assert exc.value.reason_code == "policy_denied"


def test_extract_output_references_strict_top_level_only() -> None:
    refs = extract_output_references(
        {
            "z_field": {"source_step": "step_a", "output_field": "claim_id"},
            "a_field": {"source_step": "step_b", "output_field": "claim_id"},
            "plain": "hello",
        }
    )
    assert [r.input_field for r in refs] == ["a_field", "z_field"]
    assert extract_output_references({"plain": "ok", "nested": {"x": 1}}) == ()

    malformed = [
        {"claim_id": {"source_step": "step_a", "output_field": "claim_id", "extra": 1}},
        {"claim_id": {"source_step": "step_a"}},
        {"claim_id": {"$ref": "steps.a.claim_id"}},
        {"claim_id": {"from_step": "step_a", "output_field": "claim_id"}},
        {"claim_id": {"source-step": "step_a", "output_field": "claim_id"}},
        {"claim_id": {"source_step": "BAD", "output_field": "claim_id"}},
        {"wrapper": {"claim_id": {"source_step": "step_a", "output_field": "claim_id"}}},
        {"items": [{"source_step": "step_a", "output_field": "claim_id"}]},
        {"claim_id": "{{steps.step_a.claim_id}}"},
        {"claim_id": "${step_outputs.step_a.claim_id}"},
        {"token": {"source_step": "step_a", "output_field": "claim_id"}},
        {"claim_id": {"source_step": "step_a", "output_field": "token"}},
    ]
    for tmpl in malformed:
        with pytest.raises(TaskError):
            extract_output_references(tmpl)


def test_schema_and_value_validation_reject_forged_types() -> None:
    check_schema_compatibility(
        _reimb_output_schema(),
        field_name="claim_id",
        expected_schema=_POS_INT_SCHEMA,
        schema_label="output_schema",
        step_id="step_write",
    )
    bad_schemas = [
        None,
        {"type": "array"},
        {"type": "object", "properties": {}},
        {"type": "object", "properties": {"claim_id": {"type": "string"}}},
        {"type": "object", "properties": {"claim_id": {"type": "number", "minimum": 1}}},
        {"type": "object", "properties": {"claim_id": {"type": "boolean"}}},
        {"type": "object", "properties": {"claim_id": {"type": "integer"}}},
        {"type": "object", "properties": {"claim_id": {"type": "integer", "minimum": 0}}},
        {
            "type": "object",
            "properties": {
                "claim_id": {"type": "integer", "minimum": 1, "enum": [1, True]}
            },
        },
    ]
    for bad in bad_schemas:
        with pytest.raises(TaskError):
            check_schema_compatibility(
                bad,
                field_name="claim_id",
                expected_schema=_POS_INT_SCHEMA,
                schema_label="output_schema",
                step_id="step_write",
            )

    validate_value_against_schema(
        1, _POS_INT_SCHEMA, field_name="claim_id", step_id="step_write"
    )
    for bad_val in (True, False, 0, -5, "1", 1.0, None, [1], {"id": 1}, 2**53):
        with pytest.raises(TaskError) as exc:
            validate_value_against_schema(
                bad_val, _POS_INT_SCHEMA, field_name="claim_id", step_id="step_write"
            )
        assert exc.value.reason_code == "payload_hash_mismatch"


def test_classification_validation_and_output_hash_tamper_detection() -> None:
    validate_classification_allowed(
        "internal", resource_scope=_scope(), side="source", step_id="step_write"
    )
    for bad_scope in (
        None,
        {},
        {"data_classifications": []},
        {"data_classifications": ["public"]},
        {"data_classifications": ["confidential"]},
        {"data_classifications": ["invalid"]},
    ):
        with pytest.raises(TaskError):
            validate_classification_allowed(
                "internal", resource_scope=bad_scope, side="target", step_id="step_read"
            )
    with pytest.raises(TaskError) as exc_decl:
        validate_classification_allowed(
            "internal",
            resource_scope=_scope(classifications=["internal"]),
            declaration={"data_classifications": ["public"]},
            side="source",
            step_id="step_write",
        )
    assert exc_decl.value.reason_code == "data_classification_denied"

    base_kwargs: dict[str, Any] = {
        "company_id": 1,
        "request_id": 2,
        "plan_row_id": 3,
        "step_row_id": 4,
        "plan_id": "plan_0001",
        "revision": 1,
        "step_id": "step_write",
        "task_id": "task_0001",
        "call_id": "call_0001",
        "requester_principal_id": "prin_1",
        "plan_hash": "sha256:" + "a" * 64,
        "tool_contract_hash": "b" * 64,
        "verifier_id": "ver_hub_in_process",
        "verifier_version": "1.0.0",
        "result_ref": "result_claim_10",
        "evidence_refs": ["evidence:hub:in_process:verified"],
        "output_schema": {"claim_id": _POS_INT_SCHEMA},
        "classifications": {"claim_id": "internal"},
        "values_json": {"claim_id": 10},
    }
    base_hash = compute_step_output_hash(**base_kwargs)
    assert base_hash.startswith("sha256:") and len(base_hash) == 71
    assert base_hash == compute_step_output_hash(**base_kwargs)
    for k, v in (
        ("company_id", 9),
        ("call_id", "call_0002"),
        ("values_json", {"claim_id": 11}),
        ("classifications", {"claim_id": "confidential"}),
        ("evidence_refs", ["evidence:other"]),
        ("plan_hash", "sha256:" + "c" * 64),
    ):
        mutated = {**base_kwargs, k: v}
        assert compute_step_output_hash(**mutated) != base_hash


# ---------------------------------------------------------------------------
# 2. Real PostgreSQL validate_output_edges tests
# ---------------------------------------------------------------------------


def test_validate_output_edges_positive_and_no_output_compat(
    session: Session,
) -> None:
    w = _setup_reimb_catalog(session)
    org: Org = w["org"]
    steps = _reimb_pair(w["create_cap"], w["read_cap"])
    validate_output_edges(session, company_id=org.company.id, steps=steps)

    # Compatibility: steps with no allowed_output_fields and no refs pass without policy.
    compat_step = _step_spec(
        "step_plain",
        service_key="unlisted_service",
        tool_contract_id="unlisted.action",
        tool_contract_hash="d" * 64,
        argument_template={"note": "plain"},
        allowed_output_fields=(),
    )
    validate_output_edges(session, company_id=org.company.id, steps=(compat_step,))


def test_validate_output_edges_rejects_company_dup_lifecycle_and_drift(
    session: Session,
) -> None:
    w = _setup_reimb_catalog(session)
    org: Org = w["org"]
    s1, s2 = _reimb_pair(w["create_cap"], w["read_cap"])

    for bad_cid in (0, -1, True, "1"):
        with pytest.raises(TaskError) as exc:
            validate_output_edges(session, company_id=bad_cid, steps=(s1, s2))  # type: ignore[arg-type]
        assert exc.value.reason_code == "required_input_missing"

    # Cross-company rejected
    other_org = make_org(session)
    with pytest.raises(TaskError) as exc:
        validate_output_edges(session, company_id=other_org.company.id, steps=(s1, s2))
    assert exc.value.reason_code == "tool_contract_mismatch"

    # Duplicate step_id
    with pytest.raises(TaskError) as exc:
        validate_output_edges(session, company_id=org.company.id, steps=(s1, s1))
    assert exc.value.reason_code == "task_idempotency_conflict"

    # Hash drift
    drifted_s1 = _step_spec(
        "step_write",
        tool_contract_id=REIMB_CREATE_CONTRACT,
        tool_contract_hash="f" * 64,
        argument_template={"currency": "CNY", "lines": []},
        allowed_output_fields=("claim_id",),
    )
    with pytest.raises(TaskError) as exc:
        validate_output_edges(session, company_id=org.company.id, steps=(drifted_s1, s2))
    assert exc.value.reason_code == "tool_contract_mismatch"

    # Suspended target capability rejected
    suspend_capability(session, w["read_cap"].id, reason="maintenance", actor_id=org.admin.id)
    with pytest.raises(TaskError) as exc:
        validate_output_edges(session, company_id=org.company.id, steps=(s1, s2))
    assert exc.value.reason_code == "tool_contract_mismatch"


def test_validate_output_edges_rejects_unauthorized_combos_and_whitelists(
    session: Session,
) -> None:
    w = _setup_reimb_catalog(session)
    org: Org = w["org"]

    # Disallowed call_role on source
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=org.company.id,
            steps=_reimb_pair(w["create_cap"], w["read_cap"], src_role="preview"),
        )
    assert exc.value.reason_code == "policy_denied"

    # Undeclared output field on source (missing from source allowed_output_fields)
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=org.company.id,
            steps=_reimb_pair(w["create_cap"], w["read_cap"], src_outputs=()),
        )
    assert exc.value.reason_code == "policy_denied"

    # Missing target allowed_input_fields (bidirectional whitelist)
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=org.company.id,
            steps=_reimb_pair(w["create_cap"], w["read_cap"], tgt_inputs=()),
        )
    assert exc.value.reason_code == "policy_denied"

    # Unauthorized output field
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=org.company.id,
            steps=_reimb_pair(
                w["create_cap"], w["read_cap"], src_outputs=("claim_id", "status")
            ),
        )
    assert exc.value.reason_code == "policy_denied"

    # Sensitive/control output field
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=org.company.id,
            steps=_reimb_pair(w["create_cap"], w["read_cap"], src_outputs=("token",)),
        )
    assert exc.value.reason_code == "policy_denied"

    # Transitive-only dependency rejected
    mid = _step_spec(
        "step_mid",
        tool_contract_id=REIMB_READ_CONTRACT,
        tool_contract_hash=w["read_cap"].tool_contract_hash,
        call_role="verify_readback",
        depends_on=("step_write",),
        argument_template={"claim_id": 1},
    )
    s1, s2 = _reimb_pair(
        w["create_cap"], w["read_cap"], tgt_deps=("step_mid",)
    )
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session, company_id=org.company.id, steps=(s1, mid, s2)
        )
    assert exc.value.reason_code == "task_dependency_blocked"

    # Out-of-order source step rejected (direct dependency declared, but listed after target)
    s1_ord, s2_ord = _reimb_pair(w["create_cap"], w["read_cap"])
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session, company_id=org.company.id, steps=(s2_ord, s1_ord)
        )
    assert exc.value.reason_code == "task_dependency_blocked"

    # Cross-classification rejected on source and target
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=org.company.id,
            steps=_reimb_pair(
                w["create_cap"],
                w["read_cap"],
                src_scope=_scope(classifications=["public"]),
            ),
        )
    assert exc.value.reason_code == "data_classification_denied"

    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=org.company.id,
            steps=_reimb_pair(
                w["create_cap"],
                w["read_cap"],
                tgt_scope=_scope(classifications=["confidential"]),
            ),
        )
    assert exc.value.reason_code == "data_classification_denied"

    # Unauthorized transfer to fake finance double
    fin_reg = ConnectorRegistry()
    assemble_finance_test_double(fin_reg)
    with scoped_connector_registry(fin_reg):
        fin_svc = _register_and_publish_service(
            session,
            company_id=org.company.id,
            admin_id=org.admin.id,
            service_key=FINANCE_SERVICE_KEY,
            adapter_id=FAKE_FINANCE_ADAPTER_ID,
            adapter_version=FAKE_FINANCE_ADAPTER_VERSION,
            registry=fin_reg,
        )
        fin_cap = _register_and_publish_capability(
            session,
            svc=fin_svc,
            company_id=org.company.id,
            admin_id=org.admin.id,
            tool_contract_id=FINANCE_CONTRACT_ID,
            internal_operation="voucher_draft.create",
            input_schema=_reimb_read_input_schema(),
            output_schema=_reimb_output_schema(),
            required_permissions=[],
            registry=fin_reg,
        )
    fin_step = _step_spec(
        "step_fin",
        service_key=FINANCE_SERVICE_KEY,
        tool_contract_id=FINANCE_CONTRACT_ID,
        tool_contract_hash=fin_cap.tool_contract_hash,
        depends_on=("step_write",),
        resource_scope=_scope(FINANCE_CONNECTOR_ID),
        argument_template={
            "claim_id": {"source_step": "step_write", "output_field": "claim_id"}
        },
        allowed_input_fields=("claim_id",),
    )
    with pytest.raises(TaskError) as exc:
        validate_output_edges(session, company_id=org.company.id, steps=(s1, fin_step))
    assert exc.value.reason_code == "policy_denied"


def test_validate_output_edges_rejects_weak_source_schema(
    session: Session,
) -> None:
    w_bad_src = _setup_reimb_catalog(
        session,
        create_output_schema={
            "type": "object",
            "properties": {"claim_id": {"type": "integer", "minimum": 0}},
        },
    )
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=w_bad_src["org"].company.id,
            steps=_reimb_pair(w_bad_src["create_cap"], w_bad_src["read_cap"]),
        )
    assert exc.value.reason_code == "tool_contract_mismatch"


def test_validate_output_edges_rejects_wrong_target_schema_type(
    session: Session,
) -> None:
    w_bad_tgt = _setup_reimb_catalog(
        session,
        read_input_schema={
            "type": "object",
            "properties": {"claim_id": {"type": "string"}},
            "required": ["claim_id"],
        },
    )
    with pytest.raises(TaskError) as exc:
        validate_output_edges(
            session,
            company_id=w_bad_tgt["org"].company.id,
            steps=_reimb_pair(w_bad_tgt["create_cap"], w_bad_tgt["read_cap"]),
        )
    assert exc.value.reason_code == "tool_contract_mismatch"


# ---------------------------------------------------------------------------
# 3. Real PostgreSQL independent fact verifier (ignores adapter_output)
# ---------------------------------------------------------------------------


def _make_claim_world(session: Session) -> dict[str, Any]:
    now = _utcnow()
    org = make_org(session)
    cat = ExpenseCategory(
        company_id=org.company.id, code="TRV", name="Travel", status="active"
    )
    cc = CostCenter(
        company_id=org.company.id, code="CC1", name="Ops", status="active"
    )
    session.add_all([cat, cc])
    session.flush()
    claim = ExpenseClaim(
        claim_no=f"EC-{uuid.uuid4().hex[:8]}",
        employee_id=org.employee.id,
        currency="CNY",
        total_amount=Decimal("120.50"),
        status="submitted",
        submitted_at=now,
    )
    session.add(claim)
    session.flush()
    line = ExpenseLine(
        claim_id=claim.id,
        expense_date=date(2026, 12, 20),
        category_id=cat.id,
        description="Rail ticket",
        amount=Decimal("120.50"),
        tax_amount=Decimal("0.00"),
        cost_center_id=cc.id,
    )
    session.add(line)
    session.commit()

    biz = {
        "currency": "CNY",
        "lines": [
            {
                "expense_date": "2026-12-20",
                "category_id": cat.id,
                "cost_center_id": cc.id,
                "description": "Rail ticket",
                "amount": "120.50",
                "tax_amount": "0.00",
            }
        ],
    }
    plan = SimpleNamespace(
        company_id=org.company.id,
        plan_id="plan_fact_01",
        revision=1,
        input_revision=1,
        plan_hash="sha256:" + "a" * 64,
        requester_principal_id=principal_ref("prin", org.employee.id),
    )
    step = SimpleNamespace(
        step_id="step_write",
        service_key=REIMB_SERVICE_KEY,
        tool_contract_hash="b" * 64,
        resource_scope=_scope(),
    )
    envelope = {
        "business_content": biz,
        "plan_context": {
            "plan_id": plan.plan_id,
            "revision": plan.revision,
            "plan_hash": plan.plan_hash,
            "step_id": step.step_id,
            "input_revision": plan.input_revision,
            "service_key": step.service_key,
            "tool_contract_hash": step.tool_contract_hash,
            "resource_scope": step.resource_scope,
        },
    }
    task = SimpleNamespace(
        requester_employee_id=org.employee.id,
        requester_principal_id=plan.requester_principal_id,
        payload=envelope,
        payload_hash=payload_hash(envelope),
        # Spoofed adapter_output must NEVER be trusted or read!
        result={"adapter_output": {"claim_id": 999999}},
    )
    return {
        "org": org,
        "cat": cat,
        "cc": cc,
        "claim": claim,
        "line": line,
        "plan": plan,
        "step": step,
        "task": task,
    }


def test_reimbursement_fact_verifier_positive_and_tamper_negatives(
    session: Session,
) -> None:
    w = _make_claim_world(session)
    claim: ExpenseClaim = w["claim"]
    src_policy = get_output_source_policy(
        ContractIdentity(
            adapter_id="internal.reimbursement",
            adapter_version="1.0.0",
            internal_operation="claim.create_and_submit",
            tool_contract_id=REIMB_CREATE_CONTRACT,
            tool_contract_version="1.0.0",
        )
    )
    assert src_policy is not None

    # Positive: returns verified DB claim.id, ignoring spoofed adapter_output.
    extracted = src_policy.extract_facts(
        session,
        w["plan"],
        w["step"],
        w["task"],
        f"result_claim_{claim.id}",
        ("claim_id",),
    )
    assert extracted == {"claim_id": claim.id}

    # Malformed result_ref rejected.
    for bad_ref in ("result_claim_0", "result_claim_read_1", "result_other_1"):
        with pytest.raises(TaskError):
            src_policy.extract_facts(
                session, w["plan"], w["step"], w["task"], bad_ref, ("claim_id",)
            )

    # Draft status rejected.
    claim.status = "draft"
    session.flush()
    with pytest.raises(TaskError) as exc:
        src_policy.extract_facts(
            session, w["plan"], w["step"], w["task"], f"result_claim_{claim.id}", ("claim_id",)
        )
    assert exc.value.reason_code == "evidence_missing"
    claim.status = "submitted"
    session.flush()

    # Cross-owner rejected.
    claim.employee_id = w["org"].manager.id
    session.flush()
    with pytest.raises(TaskError) as exc:
        src_policy.extract_facts(
            session, w["plan"], w["step"], w["task"], f"result_claim_{claim.id}", ("claim_id",)
        )
    assert exc.value.reason_code == "grant_scope_mismatch"
    claim.employee_id = w["org"].employee.id
    session.flush()

    # Line amount mismatch rejected.
    w["line"].amount = Decimal("999.00")
    session.flush()
    with pytest.raises(TaskError) as exc:
        src_policy.extract_facts(
            session, w["plan"], w["step"], w["task"], f"result_claim_{claim.id}", ("claim_id",)
        )
    assert exc.value.reason_code == "evidence_missing"


# ---------------------------------------------------------------------------
# 4. Early fail-closed guards & compatibility (no StepOutput table needed)
# ---------------------------------------------------------------------------


def test_resolve_and_issue_compat_and_early_guards() -> None:
    plan = SimpleNamespace(
        id=1,
        company_id=1,
        request_id=2,
        plan_id="plan_compat_01",
        revision=1,
        plan_hash="sha256:" + "a" * 64,
        requester_principal_id="prin_1",
    )
    plain_step = SimpleNamespace(
        id=10,
        plan_row_id=1,
        company_id=1,
        request_id=2,
        plan_id="plan_compat_01",
        revision=1,
        step_id="step_plain",
        depends_on=[],
        argument_template={"note": "abc", "nested": {"k": 1}},
        allowed_output_fields=[],
    )
    resolved, meta = resolve_plan_inputs(None, plan=plan, step=plain_step)  # type: ignore[arg-type]
    assert resolved == {"note": "abc", "nested": {"k": 1}}
    assert meta == []
    resolved["nested"]["k"] = 999
    assert plain_step.argument_template["nested"]["k"] == 1

    # Step without allowed_output_fields returns None immediately.
    dummy_task = SimpleNamespace(
        task_id="task_1", company_id=1, requester_principal_id="prin_1", state="succeeded", attempt=1
    )
    assert (
        issue_step_output(None, plan=plan, step=plain_step, task=dummy_task, call_id="call_0001")  # type: ignore[arg-type]
        is None
    )

    # Step with allowed_output_fields rejects invalid call_id / non-succeeded / mismatch.
    out_step = SimpleNamespace(
        **{**plain_step.__dict__, "allowed_output_fields": ["claim_id"]}
    )
    with pytest.raises(TaskError) as exc:
        issue_step_output(None, plan=plan, step=out_step, task=dummy_task, call_id="bad")  # type: ignore[arg-type]
    assert exc.value.reason_code == "task_guard_rejected"

    not_done = SimpleNamespace(**{**dummy_task.__dict__, "state": "verifying"})
    with pytest.raises(TaskError) as exc:
        issue_step_output(None, plan=plan, step=out_step, task=not_done, call_id="call_0001")  # type: ignore[arg-type]
    assert exc.value.reason_code == "task_guard_rejected"

    wrong_co = SimpleNamespace(**{**dummy_task.__dict__, "company_id": 999})
    with pytest.raises(TaskError) as exc:
        issue_step_output(None, plan=plan, step=out_step, task=wrong_co, call_id="call_0001")  # type: ignore[arg-type]
    assert exc.value.reason_code == "grant_scope_mismatch"

    # Cross-plan step rejected.
    wrong_step = SimpleNamespace(**{**plain_step.__dict__, "plan_id": "plan_other"})
    with pytest.raises(TaskError) as exc:
        resolve_plan_inputs(None, plan=plan, step=wrong_step)  # type: ignore[arg-type]
    assert exc.value.reason_code == "grant_scope_mismatch"

    # String allowed_output_fields is rejected rather than iterated as characters.
    str_fields_step = SimpleNamespace(
        **{**plain_step.__dict__, "allowed_output_fields": "claim_id"}
    )
    with pytest.raises(TaskError) as exc:
        issue_step_output(None, plan=plan, step=str_fields_step, task=dummy_task, call_id="call_0001")  # type: ignore[arg-type]
    assert exc.value.reason_code == "policy_denied"


# ---------------------------------------------------------------------------
# 5. P4-2 hardening regressions (formal StepOutput, tamper & schema guards)
# ---------------------------------------------------------------------------


def test_outputs_imports_step_output_model_directly() -> None:
    from app.plans import outputs as outputs_mod
    from app.plans.models import StepOutput

    assert not hasattr(outputs_mod, "_step_output_model")
    assert outputs_mod.StepOutput is StepOutput


def test_output_policy_rejects_illegal_schemas_and_bad_types_without_type_error(
    session: Session,
) -> None:
    # Illegal / extra / nested schema fields in check_schema_compatibility.
    illegal_prop_schemas = [
        {"type": "integer", "minimum": 1, "extra": 1},
        {"type": "integer", "minimum": 1, "$ref": "#/defs/id"},
        {"type": "integer", "minimum": 1, "properties": {"a": {"source_step": "s"}}},
        {"type": "integer", "minimum": 1, "default": 1},
        {"type": "integer", "minimum": True},
        {"type": "integer", "minimum": "1"},
        {"type": "integer", "minimum": 5, "maximum": 1},
        {"type": "integer", "minimum": 1, "maximum": "10"},
        {"type": "integer", "minimum": 1, "enum": "123"},
        {"type": "integer", "minimum": 1, "enum": []},
    ]
    for prop_schema in illegal_prop_schemas:
        with pytest.raises(TaskError):
            check_schema_compatibility(
                {"type": "object", "properties": {"claim_id": prop_schema}},
                field_name="claim_id",
                expected_schema=_POS_INT_SCHEMA,
                schema_label="output_schema",
                step_id="step_write",
            )

    # Non-string keys in root/properties/prop schemas raise TaskError, never TypeError.
    with pytest.raises(TaskError):
        check_schema_compatibility(
            {"type": "object", "properties": {1: _POS_INT_SCHEMA}},
            field_name="claim_id",
            expected_schema=_POS_INT_SCHEMA,
            schema_label="output_schema",
            step_id="step_write",
        )

    # Unhashable classification raises TaskError, never TypeError.
    with pytest.raises(TaskError) as exc_cls:
        validate_classification_allowed(
            ["internal"],  # type: ignore[arg-type]
            resource_scope=_scope(),
            side="source",
            step_id="step_write",
        )
    assert exc_cls.value.reason_code == "data_classification_denied"

    # Malformed runtime schema dicts in validate_value_against_schema raise TaskError.
    for bad_schema in (
        None,
        123,
        {1: "integer"},
        {"type": "integer", "minimum": "1"},
        {"type": "integer", "maximum": True},
        {"type": "integer", "enum": "12"},
        {"type": "string", "minLength": "1"},
        {"type": "string", "maxLength": True},
    ):
        val = "abc" if isinstance(bad_schema, dict) and bad_schema.get("type") == "string" else 1
        with pytest.raises(TaskError):
            validate_value_against_schema(
                val,
                bad_schema,  # type: ignore[arg-type]
                field_name="claim_id",
                step_id="step_write",
            )

    # compute_step_output_hash rejects malformed/non-serializable inputs with TaskError.
    base_hash_kwargs: dict[str, Any] = {
        "company_id": 1,
        "request_id": 2,
        "plan_row_id": 3,
        "step_row_id": 4,
        "plan_id": "plan_0001",
        "revision": 1,
        "step_id": "step_write",
        "task_id": "task_0001",
        "call_id": "call_0001",
        "requester_principal_id": "prin_1",
        "plan_hash": "sha256:" + "a" * 64,
        "tool_contract_hash": "b" * 64,
        "verifier_id": "ver_hub_in_process",
        "verifier_version": "1.0.0",
        "result_ref": "result_claim_10",
        "evidence_refs": ["evidence:hub:in_process:verified"],
        "output_schema": {"claim_id": _POS_INT_SCHEMA},
        "classifications": {"claim_id": "internal"},
        "values_json": {"claim_id": 10},
    }
    for bad_override in (
        {"evidence_refs": "evidence:hub:in_process:verified"},
        {"output_schema": {1: _POS_INT_SCHEMA}},
        {"values_json": {"claim_id": object()}},
        {"values_json": {"claim_id": float("nan")}},
    ):
        with pytest.raises(TaskError) as exc_h:
            compute_step_output_hash(**{**base_hash_kwargs, **bad_override})
        assert exc_h.value.reason_code == "payload_hash_mismatch"

    # Independent fact verifier rejects extra payload keys and non-claim_id requests.
    w = _make_claim_world(session)
    src_policy = get_output_source_policy(
        ContractIdentity(
            adapter_id="internal.reimbursement",
            adapter_version="1.0.0",
            internal_operation="claim.create_and_submit",
            tool_contract_id=REIMB_CREATE_CONTRACT,
            tool_contract_version="1.0.0",
        )
    )
    assert src_policy is not None
    with pytest.raises(TaskError) as exc_rf:
        src_policy.extract_facts(
            session,
            w["plan"],
            w["step"],
            w["task"],
            f"result_claim_{w['claim'].id}",
            ("claim_id", "status"),
        )
    assert exc_rf.value.reason_code == "policy_denied"

    tampered_biz = {**w["task"].payload["business_content"], "extra": "x"}
    tampered_env = {**w["task"].payload, "business_content": tampered_biz}
    tampered_task = SimpleNamespace(
        **{
            **w["task"].__dict__,
            "payload": tampered_env,
            "payload_hash": payload_hash(tampered_env),
        }
    )
    with pytest.raises(TaskError) as exc_extra:
        src_policy.extract_facts(
            session,
            w["plan"],
            w["step"],
            tampered_task,
            f"result_claim_{w['claim'].id}",
            ("claim_id",),
        )
    assert exc_extra.value.reason_code == "required_input_missing"


def test_verify_snapshot_rejects_recomputed_digest_tampering_and_extra_keys() -> None:
    from app.plans.outputs import _verify_snapshot_bindings_and_hash

    src_policy = get_output_source_policy(
        ContractIdentity(
            adapter_id="internal.reimbursement",
            adapter_version="1.0.0",
            internal_operation="claim.create_and_submit",
            tool_contract_id=REIMB_CREATE_CONTRACT,
            tool_contract_version="1.0.0",
        )
    )
    assert src_policy is not None

    plan = SimpleNamespace(
        id=3,
        company_id=1,
        request_id=2,
        plan_id="plan_snap_01",
        revision=1,
        plan_hash="sha256:" + "a" * 64,
        requester_principal_id="prin_1",
    )
    upstream_step = SimpleNamespace(
        id=4,
        plan_row_id=3,
        company_id=1,
        request_id=2,
        plan_id="plan_snap_01",
        revision=1,
        step_id="step_write",
        tool_contract_hash="b" * 64,
        allowed_output_fields=["claim_id"],
    )

    def _make_snapshot(
        *,
        result_ref: str = "result_claim_10",
        evidence_refs: Any = None,
        output_schema: Any = None,
        classifications: Any = None,
        values_json: Any = None,
        recompute: bool = True,
    ) -> SimpleNamespace:
        ev = (
            ["evidence:hub:in_process:verified"]
            if evidence_refs is None
            else evidence_refs
        )
        sch = {"claim_id": dict(_POS_INT_SCHEMA)} if output_schema is None else output_schema
        cls = {"claim_id": "internal"} if classifications is None else classifications
        vals = {"claim_id": 10} if values_json is None else values_json
        digest = (
            compute_step_output_hash(
                company_id=1,
                request_id=2,
                plan_row_id=3,
                step_row_id=4,
                plan_id="plan_snap_01",
                revision=1,
                step_id="step_write",
                task_id="task_0001",
                call_id="call_0001",
                requester_principal_id="prin_1",
                plan_hash="sha256:" + "a" * 64,
                tool_contract_hash="b" * 64,
                verifier_id="ver_hub_in_process",
                verifier_version="1.0.0",
                result_ref=result_ref,
                evidence_refs=ev,
                output_schema=sch,
                classifications=cls,
                values_json=vals,
            )
            if recompute
            else "sha256:" + "0" * 64
        )
        return SimpleNamespace(
            company_id=1,
            request_id=2,
            plan_row_id=3,
            step_row_id=4,
            plan_id="plan_snap_01",
            revision=1,
            step_id="step_write",
            task_id="task_0001",
            call_id="call_0001",
            requester_principal_id="prin_1",
            plan_hash="sha256:" + "a" * 64,
            tool_contract_hash="b" * 64,
            verifier_id="ver_hub_in_process",
            verifier_version="1.0.0",
            result_ref=result_ref,
            evidence_refs=ev,
            output_schema=sch,
            classifications=cls,
            values_json=vals,
            output_hash=digest,
        )

    # Positive baseline.
    assert (
        _verify_snapshot_bindings_and_hash(
            snapshot=_make_snapshot(),
            plan=plan,
            upstream_step=upstream_step,
            source_policy=src_policy,
            expected_task_id="task_0001",
            expected_field="claim_id",
            expected_classification="internal",
            expected_schema=_POS_INT_SCHEMA,
        )
        == 10
    )

    # Recomputed-digest tampering cases MUST all raise specific TaskError (never TypeError).
    recomputed_negatives: list[tuple[dict[str, Any], str]] = [
        # claim_id does not match bound result_ref
        (
            {"result_ref": "result_claim_10", "values_json": {"claim_id": 11}},
            "payload_hash_mismatch",
        ),
        (
            {"result_ref": "result_claim_99", "values_json": {"claim_id": 10}},
            "payload_hash_mismatch",
        ),
        # malformed result_ref
        (
            {"result_ref": "result_claim_0", "values_json": {"claim_id": 10}},
            "evidence_missing",
        ),
        (
            {"result_ref": "result_claim_read_10", "values_json": {"claim_id": 10}},
            "evidence_missing",
        ),
        (
            {"result_ref": "result_other_10", "values_json": {"claim_id": 10}},
            "evidence_missing",
        ),
        # extra keys in values_json / output_schema / classifications
        ({"values_json": {"claim_id": 10, "extra": 1}}, "policy_denied"),
        (
            {
                "output_schema": {
                    "claim_id": dict(_POS_INT_SCHEMA),
                    "extra": {"type": "string"},
                }
            },
            "tool_contract_mismatch",
        ),
        (
            {"classifications": {"claim_id": "internal", "extra": "internal"}},
            "data_classification_denied",
        ),
        # illegal / extra / nested forged / non-mapping schema field
        (
            {"output_schema": {"claim_id": {"type": "integer", "minimum": 1, "extra": 1}}},
            "tool_contract_mismatch",
        ),
        (
            {"output_schema": {"claim_id": {"type": "integer", "minimum": True}}},
            "tool_contract_mismatch",
        ),
        (
            {
                "output_schema": {
                    "claim_id": {
                        "type": "integer",
                        "minimum": 1,
                        "properties": {"x": {"source_step": "step_write"}},
                    }
                }
            },
            "tool_contract_mismatch",
        ),
        (
            {"output_schema": {"claim_id": [("type", "integer"), ("minimum", 1)]}},
            "tool_contract_mismatch",
        ),
        ({"output_schema": {"claim_id": 123}}, "tool_contract_mismatch"),
        ({"output_schema": {"claim_id": None}}, "tool_contract_mismatch"),
        # non-internal / unhashable classification
        ({"classifications": {"claim_id": "public"}}, "data_classification_denied"),
        ({"classifications": {"claim_id": "confidential"}}, "data_classification_denied"),
        ({"classifications": {"claim_id": ["internal"]}}, "data_classification_denied"),
        # invalid claim_id types/bounds
        (
            {"result_ref": "result_claim_1", "values_json": {"claim_id": True}},
            "payload_hash_mismatch",
        ),
        (
            {"result_ref": "result_claim_1", "values_json": {"claim_id": 0}},
            "payload_hash_mismatch",
        ),
        (
            {"result_ref": "result_claim_1", "values_json": {"claim_id": -1}},
            "payload_hash_mismatch",
        ),
        (
            {"result_ref": "result_claim_1", "values_json": {"claim_id": "1"}},
            "payload_hash_mismatch",
        ),
        (
            {"result_ref": "result_claim_1", "values_json": {"claim_id": 1.0}},
            "payload_hash_mismatch",
        ),
        # invalid / test_double evidence_refs
        (
            {"evidence_refs": ["evidence:test_double:hub:in_process:verified"]},
            "evidence_missing",
        ),
        ({"evidence_refs": ["not_an_evidence_ref"]}, "evidence_missing"),
        ({"evidence_refs": ["evidence:other:verified"]}, "evidence_missing"),
    ]
    for kwargs, expected_code in recomputed_negatives:
        snap = _make_snapshot(**kwargs, recompute=True)
        with pytest.raises(TaskError) as exc:
            _verify_snapshot_bindings_and_hash(
                snapshot=snap,
                plan=plan,
                upstream_step=upstream_step,
                source_policy=src_policy,
                expected_task_id="task_0001",
                expected_field="claim_id",
                expected_classification="internal",
                expected_schema=_POS_INT_SCHEMA,
            )
        assert exc.value.reason_code == expected_code

    # Values exceeding JCS safe integer range (2**53) fail at both hash time and read time.
    overflow_kwargs = {
        "result_ref": f"result_claim_{2**53}",
        "values_json": {"claim_id": 2**53},
    }
    with pytest.raises(TaskError) as exc_overflow_build:
        _make_snapshot(**overflow_kwargs, recompute=True)
    assert exc_overflow_build.value.reason_code == "payload_hash_mismatch"

    overflow_snap = _make_snapshot(**overflow_kwargs, recompute=False)
    with pytest.raises(TaskError) as exc_overflow_read:
        _verify_snapshot_bindings_and_hash(
            snapshot=overflow_snap,
            plan=plan,
            upstream_step=upstream_step,
            source_policy=src_policy,
            expected_task_id="task_0001",
            expected_field="claim_id",
            expected_classification="internal",
            expected_schema=_POS_INT_SCHEMA,
        )
    assert exc_overflow_read.value.reason_code == "payload_hash_mismatch"

    # String evidence_refs (not list/tuple) raises TaskError, never iterates chars.
    str_ev_snap = _make_snapshot(
        evidence_refs="evidence:hub:in_process:verified", recompute=False
    )
    with pytest.raises(TaskError) as exc_str_ev:
        _verify_snapshot_bindings_and_hash(
            snapshot=str_ev_snap,
            plan=plan,
            upstream_step=upstream_step,
            source_policy=src_policy,
            expected_task_id="task_0001",
            expected_field="claim_id",
            expected_classification="internal",
            expected_schema=_POS_INT_SCHEMA,
        )
    assert exc_str_ev.value.reason_code == "evidence_missing"


def test_step_output_end_to_end_persistence_resolution_and_immutability(
    session: Session,
) -> None:
    from datetime import timedelta

    from sqlalchemy import delete, select, update
    from sqlalchemy.exc import DBAPIError

    from app.api.hub_auth import HubActor, HubAuthorizationSource
    from app.api.hub_service import (
        HUB_IN_PROCESS_CRITERION_ID,
        HUB_IN_PROCESS_EVIDENCE_REF,
        HUB_IN_PROCESS_VERIFIER_ID,
        HUB_IN_PROCESS_VERIFIER_VERSION,
        execute_hub_task,
    )
    from app.governance.policies import DEFAULT_POLICY_SET_ID
    from app.governance.principal import resolve_employee_principal
    from app.identity.authorization import Principal
    from app.identity.hub_tokens import issue_token
    from app.identity.models import EmployeeChannelBinding
    from app.plans.coordinator import activate_plan_revision, submit_plan_revision
    from app.plans.dag import PlanBudgetSpec, PlanDagSpec
    from app.plans.dispatch import dispatch_step_task
    from app.plans.keys import canonical_operation_fingerprint
    from app.plans.models import PlanBudgetLedger, PlanStep, StepOutput
    from app.plans.service import (
        register_or_get_request,
        register_or_resolve_business_operation,
    )
    from app.tasks.models import Task, TaskConfirmation
    from app.tasks.service import confirm_task, record_approval
    from app.tests.governance.helpers import publish_policy

    now = _utcnow()
    w = _setup_reimb_catalog(session)
    org: Org = w["org"]
    svc: DispatchService = w["svc"]
    create_cap: DispatchCapability = w["create_cap"]
    read_cap: DispatchCapability = w["read_cap"]

    org.employee.manager_id = org.manager.id
    cat = ExpenseCategory(
        company_id=org.company.id, code="TRV", name="Travel", status="active"
    )
    cc = CostCenter(
        company_id=org.company.id, code="CC1", name="Ops", status="active"
    )
    session.add_all([cat, cc])
    session.add(
        EmployeeChannelBinding(
            employee_id=org.employee.id,
            channel_type="oidc",
            external_user_id=f"oidc-p42-{uuid.uuid4().hex[:8]}",
            status="active",
            verified_at=now,
        )
    )
    session.flush()

    policy = publish_policy(
        session,
        org,
        policy_set_id=DEFAULT_POLICY_SET_ID,
        version="2.0.0",
        rules=[
            {
                "rule_id": "reimb_submit_dual_gate",
                "capability": f"{REIMB_CREATE_CONTRACT}@{CONTRACT_VERSION}",
                "allowed_execution_modes": ["governed_resource_access"],
                "allowed_scope_types": ["connector"],
                "allowed_connector_ids": [REIMB_CONNECTOR_ID],
                "allowed_data_classifications": ["internal"],
                "required_confirmation": True,
                "required_approval": True,
                "max_calls": 5,
                "max_runtime_seconds": 300,
                "ttl_seconds": 3600,
            },
            {
                "rule_id": "reimb_read_gate",
                "capability": f"{REIMB_READ_CONTRACT}@{CONTRACT_VERSION}",
                "allowed_execution_modes": ["governed_resource_access"],
                "allowed_scope_types": ["connector"],
                "allowed_connector_ids": [REIMB_CONNECTOR_ID],
                "allowed_data_classifications": ["internal"],
                "required_confirmation": False,
                "required_approval": False,
                "max_calls": 5,
                "max_runtime_seconds": 300,
                "ttl_seconds": 3600,
            },
        ],
        hard_denies=[],
    )
    issued = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
        now=now,
    )
    gov = resolve_employee_principal(
        session,
        employee_id=org.employee.id,
        identity_assurance="verified_signed_token",
        principal_type="person",
    )
    actor = HubActor(
        identity=Principal(employee_id=org.employee.id, company_id=org.company.id),
        governance=gov,
        auth_source=HubAuthorizationSource(
            source_kind="hub_token",
            company_id=org.company.id,
            employee_id=org.employee.id,
            token_id=issued.token_id,
            audience="hub",
            scopes=tuple(issued.scopes),
            expires_at=issued.expires_at,
        ),
        request_id=f"hubreq_{uuid.uuid4().hex[:16]}",
    )
    approver = resolve_employee_principal(session, employee_id=org.manager.id)
    session.commit()

    biz = {
        "currency": "CNY",
        "lines": [
            {
                "expense_date": "2026-12-20",
                "category_id": cat.id,
                "cost_center_id": cc.id,
                "description": "P4-2 train ticket",
                "amount": "150.00",
                "tax_amount": "0.00",
            }
        ],
    }
    cleaned_content, op_fp = canonical_operation_fingerprint(biz)
    req_reg = register_or_get_request(
        session,
        company_id=org.company.id,
        requester_principal_id=gov.principal_id,
        source="hub_api",
        idempotency_key=f"p42-req-{uuid.uuid4().hex[:12]}",
        normalized_input={"intent": "p42_outputs", "payload": cleaned_content},
        requester_employee_id=org.employee.id,
        source_token_id=issued.token_id,
        now=now,
    )
    op_res = register_or_resolve_business_operation(
        session,
        company_id=org.company.id,
        service_id=svc.id,
        business_domain=REIMB_SERVICE_KEY,
        action="claim.create_and_submit",
        business_content=cleaned_content,
        natural_id=f"reimb-p42-{uuid.uuid4().hex[:10]}",
        first_request_id=req_reg.request.id,
        now=now,
    )
    hub_criteria = [
        {
            "criterion_id": HUB_IN_PROCESS_CRITERION_ID,
            "type": "verifier_result",
            "verifier": {
                "verifier_id": HUB_IN_PROCESS_VERIFIER_ID,
                "version": HUB_IN_PROCESS_VERIFIER_VERSION,
            },
            "expected": "passed",
            "evidence_ref": HUB_IN_PROCESS_EVIDENCE_REF,
        }
    ]
    hub_cond = {"completion_criteria": hub_criteria}
    hub_goal = {"summary": "P4-2 step output test", "completion_criteria": hub_criteria}

    plan_id = f"plan_{uuid.uuid4().hex[:12]}"
    s1 = PlanStepSpec(
        step_id="step_write",
        action_id=REIMB_CREATE_CONTRACT,
        call_role="primary_write",
        service_key=svc.service_key,
        tool_contract_id=create_cap.tool_contract_id,
        tool_contract_version=create_cap.tool_contract_version,
        tool_contract_hash=create_cap.tool_contract_hash,
        resource_scope=_scope(),
        argument_template=cleaned_content,
        allowed_output_fields=("claim_id",),
        completion_condition=hub_cond,
        operation_key=op_res.operation.operation_key,
        operation_fingerprint=op_fp,
        estimated_calls=1,
        estimated_cost_units=Decimal("10"),
        timeout_seconds=120,
    )
    s2 = PlanStepSpec(
        step_id="step_read",
        action_id=REIMB_READ_CONTRACT,
        call_role="verify_readback",
        service_key=svc.service_key,
        tool_contract_id=read_cap.tool_contract_id,
        tool_contract_version=read_cap.tool_contract_version,
        tool_contract_hash=read_cap.tool_contract_hash,
        depends_on=("step_write",),
        resource_scope=_scope(),
        argument_template={
            "claim_id": {"source_step": "step_write", "output_field": "claim_id"}
        },
        allowed_input_fields=("claim_id",),
        completion_condition=hub_cond,
        estimated_calls=1,
        estimated_cost_units=Decimal("1"),
        timeout_seconds=60,
    )
    plan_spec = PlanDagSpec(
        company_id=org.company.id,
        plan_id=plan_id,
        revision=1,
        input_revision=1,
        requester_principal_id=gov.principal_id,
        owner_principal_id=gov.principal_id,
        budget=PlanBudgetSpec(
            max_calls=2,
            max_cost_units=Decimal("20"),
            max_runtime_seconds=600,
        ),
        steps=(s1, s2),
    )
    sub = submit_plan_revision(
        session,
        actor=gov,
        definition=plan_spec,
        request_id=req_reg.request.id,
        requester_employee_id=org.employee.id,
        owner_employee_id=org.employee.id,
        operation_bindings={"step_write": op_res.operation.id},
        now=now,
    )
    act = activate_plan_revision(
        session,
        actor=gov,
        company_id=org.company.id,
        request_id=req_reg.request.id,
        revision=1,
        expected_active_revision=0,
        now=now,
    )
    disp = dispatch_step_task(
        session,
        plan_id=plan_id,
        revision=1,
        step_id="step_write",
        actor=actor,
        goal=hub_goal,
        approver=approver,
        policy_set_id=policy.policy_set_id,
        policy_version=policy.version,
        now=now,
    )
    approved = record_approval(
        session, task_id=disp.task.task_id, actor=approver, decision="approve", now=now
    )
    conf = session.scalar(
        select(TaskConfirmation).where(
            TaskConfirmation.task_id == approved.task_id,
            TaskConfirmation.status == "pending",
        )
    )
    assert conf is not None
    queued = confirm_task(
        session,
        task_id=approved.task_id,
        actor=gov,
        confirmation_id=conf.confirmation_id,
        channel="web",
        now=now,
    )
    session.commit()

    exec_out = execute_hub_task(
        session,
        actor=actor,
        task_id=queued.task_id,
        expected_revision=queued.state_revision,
        now=now + timedelta(seconds=1),
    )
    session.commit()
    assert exec_out["state"] == "succeeded"
    claim_id = exec_out["result"]["adapter_output"]["claim_id"]

    step_write_row = session.scalar(
        select(PlanStep).where(
            PlanStep.plan_row_id == act.plan.id, PlanStep.step_id == "step_write"
        )
    )
    step_read_row = session.scalar(
        select(PlanStep).where(
            PlanStep.plan_row_id == act.plan.id, PlanStep.step_id == "step_read"
        )
    )
    assert step_write_row is not None and step_read_row is not None
    snap = session.scalar(
        select(StepOutput).where(StepOutput.step_row_id == step_write_row.id)
    )
    assert snap is not None
    assert snap.values_json == {"claim_id": claim_id}
    assert snap.classifications == {"claim_id": "internal"}
    assert snap.output_schema == {"claim_id": _POS_INT_SCHEMA}
    assert snap.result_ref == f"result_claim_{claim_id}"

    # Poison raw adapter_output on upstream Task; resolve_plan_inputs MUST still
    # return the verified StepOutput claim_id and never read adapter_output.
    write_task = session.scalar(
        select(Task)
        .where(Task.task_id == queued.task_id)
        .execution_options(populate_existing=True)
    )
    assert write_task is not None
    orig_result = dict(write_task.result or {})
    poisoned_result = {**orig_result, "adapter_output": {"claim_id": 999999}}
    write_task.result = poisoned_result
    session.commit()

    resolved_args, ref_meta = resolve_plan_inputs(
        session, plan=act.plan, step=step_read_row
    )
    assert resolved_args == {"claim_id": claim_id}
    assert len(ref_meta) == 1
    assert ref_meta[0]["output_hash"] == snap.output_hash
    assert ref_meta[0]["call_id"] == snap.call_id

    # Idempotent re-entry returns exact same row; different call_id conflicts.
    ledger_row = session.scalar(
        select(PlanBudgetLedger).where(PlanBudgetLedger.call_id == snap.call_id)
    )
    assert ledger_row is not None
    again = issue_step_output(
        session,
        plan=act.plan,
        step=step_write_row,
        task=write_task,
        call_id=snap.call_id,
        now=now,
    )
    assert again is not None and again.id == snap.id

    with pytest.raises(TaskError) as exc_call:
        issue_step_output(
            session,
            plan=act.plan,
            step=step_write_row,
            task=write_task,
            call_id="call_other_9999",
            now=now,
        )
    assert exc_call.value.reason_code == "grant_scope_mismatch"

    # Tampered upstream provenance is rejected by resolve_plan_inputs.
    write_task.result = {**orig_result, "evidence_provenance": "test_double"}
    session.flush()
    with pytest.raises(TaskError) as exc_prov:
        resolve_plan_inputs(session, plan=act.plan, step=step_read_row)
    assert exc_prov.value.reason_code == "evidence_missing"
    write_task.result = {**orig_result, "is_test_double": True}
    session.flush()
    with pytest.raises(TaskError) as exc_td:
        resolve_plan_inputs(session, plan=act.plan, step=step_read_row)
    assert exc_td.value.reason_code == "evidence_missing"
    write_task.result = orig_result
    session.commit()

    # Migration 0027 immutability trigger blocks UPDATE and DELETE on step_outputs.
    with pytest.raises(DBAPIError):
        with session.begin_nested():
            session.execute(
                update(StepOutput)
                .where(StepOutput.id == snap.id)
                .values(values_json={"claim_id": claim_id + 1})
            )
    with pytest.raises(DBAPIError):
        with session.begin_nested():
            session.execute(delete(StepOutput).where(StepOutput.id == snap.id))
