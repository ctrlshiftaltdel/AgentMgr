"""Tests for P4-1 (#198): static DAG validation, digest, migration 0026 & immutability."""

from __future__ import annotations

import ast
from datetime import UTC, datetime
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import app.plans.models  # noqa: F401
from app.db.base import Base
from app.db.models.organization import Company, Employee
from app.dispatch.catalog.models import (
    DispatchCapability,
    DispatchService,
    DispatchServiceCompany,
)
from app.governance.policies import payload_hash
from app.governance.principal import principal_ref
from app.plans.dag import (
    MAX_EXPANDED_STEPS,
    DagValidationError,
    expand_action_calls,
    validate_and_normalize_plan_dag,
)
from app.plans.models import (
    BusinessOperation,
    BusinessOperationTask,
    HubRequest,
    Plan,
    PlanBudgetLedger,
    PlanStep,
    PlanStepTask,
)
from app.tasks.models import Task
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
P4_1_TABLES: frozenset[str] = frozenset(
    {"plans", "plan_steps", "plan_step_tasks", "plan_budget_ledger"}
)
_HEX_A = "a" * 64
_HEX_B = "b" * 64
_HEX_C = "c" * 64
_NOW = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)


def _scope(
    resource_id: str = "res_invoice_001",
    *,
    classifications: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "scope_type": "self",
        "resource_ids": [resource_id],
        "connector_ids": ["conn_finance_01"],
        "exclude_resource_ids": [],
        "data_classifications": classifications or ["internal"],
    }


def _step_dict(
    step_id: str = "step_a",
    *,
    action_id: str = "archive_invoice",
    call_role: str = "primary_write",
    service_key: str = "finance.vouchers",
    tool_contract_id: str = "finance.vouchers.create",
    tool_contract_version: str = "1.0.0",
    tool_contract_hash: str = _HEX_A,
    depends_on: list[str] | None = None,
    resource_scope: dict[str, Any] | None = None,
    argument_template: dict[str, Any] | None = None,
    allowed_input_fields: list[str] | None = None,
    allowed_output_fields: list[str] | None = None,
    completion_condition: dict[str, Any] | None = None,
    operation_key: str | None = "finance:create_voucher:inv_001",
    operation_fingerprint: str | None = _HEX_B,
    estimated_calls: int = 1,
    estimated_cost_units: int | Decimal | str = "1.00",
    timeout_seconds: int = 60,
) -> dict[str, Any]:
    return {
        "step_id": step_id,
        "action_id": action_id,
        "call_role": call_role,
        "service_key": service_key,
        "tool_contract_id": tool_contract_id,
        "tool_contract_version": tool_contract_version,
        "tool_contract_hash": tool_contract_hash,
        "depends_on": [] if depends_on is None else depends_on,
        "resource_scope": _scope() if resource_scope is None else resource_scope,
        "argument_template": (
            {"invoice_ref": "inv_001", "amount": "100.00"}
            if argument_template is None
            else argument_template
        ),
        "allowed_input_fields": (
            ["invoice_ref", "amount"]
            if allowed_input_fields is None
            else allowed_input_fields
        ),
        "allowed_output_fields": (
            ["voucher_id"] if allowed_output_fields is None else allowed_output_fields
        ),
        "completion_condition": (
            {"validator": "voucher_readback", "version": "1.0.0"}
            if completion_condition is None
            else completion_condition
        ),
        "operation_key": operation_key,
        "operation_fingerprint": operation_fingerprint,
        "estimated_calls": estimated_calls,
        "estimated_cost_units": estimated_cost_units,
        "timeout_seconds": timeout_seconds,
    }


def _plan_dict(
    steps: list[dict[str, Any]] | tuple[Any, ...] | None = None,
    *,
    company_id: int = 1,
    plan_id: str = "plan_example_0001",
    revision: int = 1,
    input_revision: int = 1,
    requester_principal_id: str = "prin_0001",
    owner_principal_id: str = "prin_0001",
    deadline_at: str | None = "2026-12-30T12:00:00Z",
    budget: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "company_id": company_id,
        "plan_id": plan_id,
        "revision": revision,
        "input_revision": input_revision,
        "requester_principal_id": requester_principal_id,
        "owner_principal_id": owner_principal_id,
        "deadline_at": deadline_at,
        "budget": (
            {
                "max_steps": MAX_EXPANDED_STEPS,
                "max_calls": 20,
                "max_cost_units": "50.00",
                "max_runtime_seconds": 1200,
            }
            if budget is None
            else budget
        ),
        "steps": [_step_dict()] if steps is None else list(steps),
    }


# ---------------------------------------------------------------------------
# Pure DAG validation, canonicalization and §3.2 digest tests
# ---------------------------------------------------------------------------


def test_dag_canonicalization_order_invariance_and_payload_hash() -> None:
    s1 = _step_dict(
        "archive",
        depends_on=[],
        allowed_input_fields=["dir_ref", "doc_ref"],
        allowed_output_fields=["file_id", "etag"],
        resource_scope=_scope(classifications=["confidential", "internal"]),
        estimated_cost_units="1.500",
    )
    s2 = _step_dict(
        "verify",
        call_role="verify_readback",
        depends_on=["archive"],
        estimated_cost_units="0.50",
    )
    s3 = _step_dict(
        "draft",
        depends_on=["verify", "archive"],
        estimated_cost_units=Decimal("2.00"),
    )

    first = validate_and_normalize_plan_dag(_plan_dict([s3, s1, s2]))
    second = validate_and_normalize_plan_dag(
        _plan_dict(
            [
                _step_dict(
                    "archive",
                    depends_on=[],
                    allowed_input_fields=["doc_ref", "dir_ref"],
                    allowed_output_fields=["etag", "file_id"],
                    resource_scope=_scope(classifications=["internal", "confidential"]),
                    estimated_cost_units="1.5",
                ),
                _step_dict(
                    "draft",
                    depends_on=["archive", "verify"],
                    estimated_cost_units="2",
                ),
                _step_dict(
                    "verify",
                    call_role="verify_readback",
                    depends_on=["archive"],
                    estimated_cost_units=Decimal("0.5"),
                ),
            ]
        )
    )

    assert [s.step_id for s in first.ordered_steps] == ["archive", "verify", "draft"]
    assert first.step_order_map == {"archive": 0, "verify": 1, "draft": 2}
    assert first.plan_hash == second.plan_hash
    assert first.plan_hash == payload_hash(first.canonical_document)
    assert first.total_estimated_calls == 3
    assert first.total_estimated_cost_units == Decimal("4")
    assert first.total_estimated_runtime_seconds == 180
    assert first.critical_path_seconds == 180


def test_dag_plan_hash_covers_section_3_2_fields() -> None:
    baseline = validate_and_normalize_plan_dag(_plan_dict())

    mutations = [
        _plan_dict(company_id=2),
        _plan_dict(plan_id="plan_example_0002"),
        _plan_dict(revision=2),
        _plan_dict(input_revision=2),
        _plan_dict(requester_principal_id="prin_0002"),
        _plan_dict(owner_principal_id="prin_0002"),
        _plan_dict(deadline_at="2026-12-31T12:00:00Z"),
        _plan_dict(
            budget={
                "max_steps": 10,
                "max_calls": 21,
                "max_cost_units": "50.00",
                "max_runtime_seconds": 1200,
            }
        ),
        _plan_dict([_step_dict(service_key="finance.ledger")]),
        _plan_dict([_step_dict(tool_contract_id="finance.vouchers.post")]),
        _plan_dict([_step_dict(tool_contract_version="1.1.0")]),
        _plan_dict([_step_dict(tool_contract_hash=_HEX_C)]),
        _plan_dict([_step_dict(operation_key="finance:create_voucher:inv_002")]),
        _plan_dict([_step_dict(operation_fingerprint=_HEX_C)]),
        _plan_dict([_step_dict(resource_scope=_scope("res_invoice_002"))]),
        _plan_dict(
            [_step_dict(argument_template={"invoice_ref": "inv_001", "amount": "101.00"})]
        ),
        _plan_dict([_step_dict(allowed_input_fields=["invoice_ref"])]),
        _plan_dict([_step_dict(allowed_output_fields=["voucher_no"])]),
        _plan_dict(
            [_step_dict(completion_condition={"validator": "voucher_readback", "version": "2.0.0"})]
        ),
        _plan_dict([_step_dict(timeout_seconds=61)]),
        _plan_dict([_step_dict(estimated_calls=2)]),
        _plan_dict([_step_dict(estimated_cost_units="2.00")]),
    ]

    for mutated in mutations:
        result = validate_and_normalize_plan_dag(mutated)
        assert result.plan_hash != baseline.plan_hash


def test_dag_expanded_step_limit_boundary_and_action_expansion() -> None:
    ten_steps = [_step_dict(f"step_{i}") for i in range(10)]
    ok = validate_and_normalize_plan_dag(_plan_dict(ten_steps))
    assert len(ok.ordered_steps) == 10

    eleven_steps = [_step_dict(f"step_{i}") for i in range(11)]
    with pytest.raises(DagValidationError) as exc_info:
        validate_and_normalize_plan_dag(_plan_dict(eleven_steps))
    assert exc_info.value.reason_code == "plan_step_limit_exceeded"
    assert "展开后的受控调用步数上限" in str(exc_info.value)

    def _call(role: str) -> dict[str, Any]:
        return {
            "service_key": "finance.vouchers",
            "tool_contract_id": f"finance.vouchers.{role}",
            "tool_contract_version": "1.0.0",
            "tool_contract_hash": _HEX_A,
            "resource_scope": _scope(),
            "argument_template": {"invoice_ref": "inv_001"},
            "completion_condition": {"validator": "ok"},
            "timeout_seconds": 60,
        }

    # 2 actions * 3 calls = 6 expanded steps (valid, chained sequentially)
    two_actions = [
        {
            "action_id": "archive",
            "calls": {
                "preview": _call("preview"),
                "primary_write": _call("write"),
                "verify_readback": _call("readback"),
            },
        },
        {
            "action_id": "draft",
            "depends_on": ["archive"],
            "calls": {
                "preview": _call("preview"),
                "primary_write": _call("write"),
                "verify_readback": _call("readback"),
            },
        },
    ]
    expanded_ok = expand_action_calls(two_actions)
    dag_ok = validate_and_normalize_plan_dag(_plan_dict(expanded_ok))
    assert [s.step_id for s in dag_ok.ordered_steps] == [
        "archive__preview",
        "archive__primary_write",
        "archive__verify_readback",
        "draft__preview",
        "draft__primary_write",
        "draft__verify_readback",
    ]
    assert dag_ok.ordered_steps[3].depends_on == ("archive__verify_readback",)

    # 4 actions * 3 calls = 12 expanded steps -> exceeds 10-call cap
    four_actions = [
        {
            "action_id": f"act_{i}",
            "calls": {
                "preview": _call("preview"),
                "primary_write": _call("write"),
                "verify_readback": _call("readback"),
            },
        }
        for i in range(4)
    ]
    expanded_too_many = expand_action_calls(four_actions)
    assert len(expanded_too_many) == 12
    with pytest.raises(DagValidationError) as exc_over:
        validate_and_normalize_plan_dag(_plan_dict(expanded_too_many))
    assert exc_over.value.reason_code == "plan_step_limit_exceeded"
    assert "展开后的受控调用步数上限" in str(exc_over.value)


def test_dag_rejects_cycles_unknown_deps_self_dep_and_duplicates() -> None:
    # Self dependency
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(_plan_dict([_step_dict("a", depends_on=["a"])]))
    assert exc.value.reason_code == "plan_self_dependency"

    # Unknown dependency
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict([_step_dict("a", depends_on=["missing"])])
        )
    assert exc.value.reason_code == "plan_unknown_dependency"

    # Duplicate step_id
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict([_step_dict("a"), _step_dict("a")])
        )
    assert exc.value.reason_code == "plan_duplicate_step"

    # 3-node cycle
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict(
                [
                    _step_dict("a", depends_on=["c"]),
                    _step_dict("b", depends_on=["a"]),
                    _step_dict("c", depends_on=["b"]),
                ]
            )
        )
    assert exc.value.reason_code == "plan_cycle_detected"

    # Diamond DAG is acyclic and valid
    diamond = validate_and_normalize_plan_dag(
        _plan_dict(
            [
                _step_dict("start"),
                _step_dict("left", depends_on=["start"]),
                _step_dict("right", depends_on=["start"]),
                _step_dict("end", depends_on=["left", "right"]),
            ]
        )
    )
    assert [s.step_id for s in diamond.ordered_steps] == [
        "start",
        "left",
        "right",
        "end",
    ]
    assert diamond.critical_path_seconds == 180
    assert diamond.total_estimated_runtime_seconds == 240


def test_dag_rejects_over_budget_and_cross_step_refs() -> None:
    # Step count > budget.max_steps
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict(
                [_step_dict("a"), _step_dict("b")],
                budget={
                    "max_steps": 1,
                    "max_calls": 10,
                    "max_cost_units": "10",
                    "max_runtime_seconds": 300,
                },
            )
        )
    assert exc.value.reason_code == "plan_step_limit_exceeded"

    # Calls exceeded
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict(
                [_step_dict("a", estimated_calls=2), _step_dict("b", estimated_calls=2)],
                budget={
                    "max_steps": 10,
                    "max_calls": 3,
                    "max_cost_units": "10",
                    "max_runtime_seconds": 300,
                },
            )
        )
    assert exc.value.reason_code == "plan_budget_exceeded"

    # Cost exceeded (exact decimal boundary)
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict(
                [
                    _step_dict("a", estimated_cost_units="0.20"),
                    _step_dict("b", estimated_cost_units="0.11"),
                ],
                budget={
                    "max_steps": 10,
                    "max_calls": 10,
                    "max_cost_units": "0.30",
                    "max_runtime_seconds": 300,
                },
            )
        )
    assert exc.value.reason_code == "plan_budget_exceeded"

    # Total runtime exceeded
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict(
                [_step_dict("a", timeout_seconds=180), _step_dict("b", timeout_seconds=180)],
                budget={
                    "max_steps": 10,
                    "max_calls": 10,
                    "max_cost_units": "10",
                    "max_runtime_seconds": 300,
                },
            )
        )
    assert exc.value.reason_code == "plan_budget_exceeded"

    # Cross-step data references unconditionally rejected until P4-2
    for bad_args in (
        {"invoice_file": {"source_step": "archive", "output_field": "file_id"}},
        {"invoice_file": {"Source_Step": "archive"}},
        {"invoice_file": {"sourceStep": "archive"}},
        {"nested": [{"$REF": "steps.archive.file_id"}]},
        {"payload": {"from_step": "archive"}},
        {"payload": {"step_output": "archive.file_id"}},
        {"payload": {"output_ref": "file_id"}},
        {"invoice_file": "{{steps.archive.outputs.file_id}}"},
        {"invoice_file": "{{STEPS['archive'].file_id}}"},
        {"invoice_file": "${step.archive.file_id}"},
        {"invoice_file": "${step_outputs.archive.file_id}"},
    ):
        with pytest.raises(DagValidationError) as exc:
            validate_and_normalize_plan_dag(
                _plan_dict([_step_dict("draft", argument_template=bad_args)])
            )
        assert exc.value.reason_code == "plan_cross_step_ref_rejected"

    # Cross-step ref inside completion_condition also rejected
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict(
                [
                    _step_dict(
                        "draft",
                        completion_condition={"ref": {"Source-Step": "archive"}},
                    )
                ]
            )
        )
    assert exc.value.reason_code == "plan_cross_step_ref_rejected"

    # Cost precision is preserved even under a narrow caller Decimal context
    with localcontext() as ctx:
        ctx.prec = 4
        precise = validate_and_normalize_plan_dag(
            _plan_dict(
                [
                    _step_dict("a", estimated_cost_units=Decimal("100000.123456")),
                    _step_dict("b", estimated_cost_units=Decimal("0.000001")),
                ],
                budget={
                    "max_steps": 10,
                    "max_calls": 10,
                    "max_cost_units": Decimal("100000.123457"),
                    "max_runtime_seconds": 300,
                },
            )
        )
    assert precise.total_estimated_cost_units == Decimal("100000.123457")
    assert precise.canonical_document["budget"]["max_cost_units"] == "100000.123457"

    # Scale > 6 rejected (including trailing zero beyond scale 6)
    for bad_cost in (Decimal("1.0000000"), "1.0000001", Decimal("sNaN")):
        with pytest.raises(DagValidationError) as exc:
            validate_and_normalize_plan_dag(
                _plan_dict([_step_dict("a", estimated_cost_units=bad_cost)])
            )
        assert exc.value.reason_code == "invalid_plan_dag"


def test_dag_strict_typing_and_forbidden_fields() -> None:
    # bool rejected as int
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(_plan_dict(company_id=True))  # type: ignore[arg-type]
    assert exc.value.reason_code == "invalid_plan_dag"

    # float rejected for cost_units
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict([_step_dict(estimated_cost_units=1.5)])  # type: ignore[arg-type]
        )
    assert exc.value.reason_code == "invalid_plan_dag"

    # Unknown top-level key rejected
    bad_plan = _plan_dict()
    bad_plan["unexpected"] = True
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(bad_plan)
    assert exc.value.reason_code == "invalid_plan_dag"

    # Unpaired operation_key / operation_fingerprint rejected
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict([_step_dict(operation_key="k", operation_fingerprint=None)])
        )
    assert exc.value.reason_code == "invalid_plan_dag"

    # Credential / temp URL rejected (including nested, camelCase and kebab-case)
    for bad_args in (
        {"access_token": "value"},
        {"presigned_url": "value"},
        {"approval_url": "value"},
        {"nested": [{"access-token": "value"}]},
        {"nested": {"presignedUrl": "value"}},
        {"nested": {"Token_Hash": "value"}},
    ):
        with pytest.raises(DagValidationError) as exc:
            validate_and_normalize_plan_dag(
                _plan_dict([_step_dict(argument_template=bad_args)])
            )
        assert exc.value.reason_code == "plan_forbidden_field"

    # Excessive nesting depth rejected cleanly instead of RecursionError
    deep: Any = "leaf"
    for _ in range(40):
        deep = {"wrap": deep}
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict([_step_dict(argument_template=deep)])
        )
    assert exc.value.reason_code == "invalid_plan_dag"

    # Non-concrete scope rejected
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan_dict([_step_dict(resource_scope={"scope_type": "undetermined"})])
        )
    assert exc.value.reason_code == "invalid_plan_dag"


# ---------------------------------------------------------------------------
# Migration 0026 consistency, downgrade guard and DB immutability tests
# ---------------------------------------------------------------------------


def test_migration_0026_single_head_and_no_app_imports() -> None:
    cfg = alembic_config()
    scripts = ScriptDirectory.from_config(cfg)
    assert scripts.get_heads() == ["0032_upstream_oauth_connections"]
    rev_0029 = scripts.get_revision("0029_step_outputs_invoice")
    assert rev_0029 is not None
    assert rev_0029.down_revision == "0028_online_handoffs"
    rev_0028 = scripts.get_revision("0028_online_handoffs")
    assert rev_0028 is not None
    assert rev_0028.down_revision == "0027_step_outputs"
    rev_0027 = scripts.get_revision("0027_step_outputs")
    assert rev_0027 is not None
    assert rev_0027.down_revision == "0026_static_dag"
    rev = scripts.get_revision("0026_static_dag")
    assert rev is not None
    assert rev.down_revision == "0025_outbox_leases"

    source = (
        REPO_ROOT / "migrations" / "versions" / "0026_static_dag.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    offenders = [name for name in imported if name == "app" or name.startswith("app.")]
    assert offenders == []

    mig_0029_path: Path = (
        REPO_ROOT / "migrations" / "versions" / "0029_step_outputs_invoice.py"
    )
    tree_0029 = ast.parse(mig_0029_path.read_text(encoding="utf-8"))
    imported_0029: list[str] = []
    for node in ast.walk(tree_0029):
        if isinstance(node, ast.Import):
            imported_0029.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_0029.append(node.module)
    offenders_0029 = [
        name for name in imported_0029 if name == "app" or name.startswith("app.")
    ]
    assert offenders_0029 == []


def test_migration_0026_matches_orm_metadata(test_db_url: str) -> None:
    engine = create_engine(test_db_url)
    try:
        with engine.connect() as connection:
            ctx = MigrationContext.configure(
                connection,
                opts={"compare_type": True},
            )
            diffs = compare_metadata(ctx, Base.metadata)
        relevant_diffs = [
            diff
            for diff in diffs
            if any(table in repr(diff) for table in P4_1_TABLES)
        ]
        assert relevant_diffs == [], f"ORM/migration drift detected: {relevant_diffs}"
    finally:
        engine.dispose()


def _seed_fixtures(session: Session) -> dict[str, Any]:
    company_a = Company(name="Acme A")
    company_b = Company(name="Acme B")
    session.add_all([company_a, company_b])
    session.flush()

    emp_a1 = Employee(company_id=company_a.id, employee_no="A001", status="active")
    emp_a2 = Employee(company_id=company_a.id, employee_no="A002", status="active")
    emp_b1 = Employee(company_id=company_b.id, employee_no="B001", status="active")
    session.add_all([emp_a1, emp_a2, emp_b1])
    session.flush()

    svc = DispatchService(service_key="finance.vouchers", declaration={"v": 1})
    session.add(svc)
    session.flush()
    session.add(DispatchServiceCompany(service_id=svc.id, company_id=company_a.id))
    session.flush()

    cap = DispatchCapability(
        service_id=svc.id,
        tool_contract_id="finance.vouchers.create",
        tool_contract_version="1.0.0",
        tool_contract_hash=_HEX_A,
        declaration={"v": 1},
    )
    session.add(cap)
    session.flush()

    req = HubRequest(
        request_id="req_p41_0001",
        company_id=company_a.id,
        requester_principal_id=principal_ref("prin", emp_a1.id),
        requester_employee_id=emp_a1.id,
        source="hub_rest",
        idempotency_key="idem_p41_0001",
        input_hash=_HEX_B,
        normalized_input={"action": "archive_and_draft"},
        input_revision=1,
        plan_revision=1,
        input_versions=[],
        status="accepted",
    )
    session.add(req)
    session.flush()

    op_row = BusinessOperation(
        operation_id="op_p41_0001",
        company_id=company_a.id,
        service_id=svc.id,
        operation_key="finance:create_voucher:inv_001",
        natural_business_key="finance:create_voucher:inv_001",
        key_origin="natural",
        business_domain="finance",
        action="create_voucher",
        operation_fingerprint=_HEX_B,
        canonical_content={"amount": "100.00"},
        first_request_id=req.id,
    )
    session.add(op_row)
    session.flush()

    def _make_task(task_id: str, company_id: int, emp_id: int) -> Task:
        t = Task(
            company_id=company_id,
            task_id=task_id,
            idempotency_key=f"idem_{task_id}",
            request_hash=f"sha256:{_HEX_A}",
            correlation_id=f"corr_{task_id}",
            requester_principal_id=principal_ref("prin", emp_id),
            requester_employee_id=emp_id,
        )
        session.add(t)
        session.flush()
        return t

    t1 = _make_task("task_p41_0001", company_a.id, emp_a1.id)
    t2 = _make_task("task_p41_0002", company_a.id, emp_a1.id)
    t3 = _make_task("task_p41_0003", company_a.id, emp_a1.id)
    t4 = _make_task("task_p41_0004", company_a.id, emp_a1.id)
    tb = _make_task("task_p41_b001", company_b.id, emp_b1.id)

    session.commit()
    return {
        "company_a": company_a.id,
        "company_b": company_b.id,
        "emp_a1": emp_a1.id,
        "emp_a2": emp_a2.id,
        "emp_b1": emp_b1.id,
        "svc_id": svc.id,
        "cap_id": cap.id,
        "req_id": req.id,
        "op_id": op_row.id,
        "t1": t1.task_id,
        "t2": t2.task_id,
        "t3": t3.task_id,
        "t4": t4.task_id,
        "tb": tb.task_id,
    }


def _make_plan(
    session: Session,
    fx: dict[str, Any],
    *,
    plan_id: str = "plan_p41_0001",
    revision: int = 1,
    input_revision: int = 1,
    max_calls: int = 3,
    max_cost: Decimal | None = Decimal("10.00"),
    revision_state: str = "pending",
    activated_at: datetime | None = None,
) -> Plan:
    plan = Plan(
        plan_id=plan_id,
        company_id=fx["company_a"],
        request_id=fx["req_id"],
        revision=revision,
        input_revision=input_revision,
        plan_hash=f"sha256:{_HEX_A}",
        canonical_plan={"schema_version": "plan-dag-v1", "revision": revision},
        requester_principal_id=principal_ref("prin", fx["emp_a1"]),
        requester_employee_id=fx["emp_a1"],
        owner_principal_id=principal_ref("prin", fx["emp_a1"]),
        owner_employee_id=fx["emp_a1"],
        budget_max_steps=10,
        budget_max_calls=max_calls,
        budget_max_cost_units=max_cost,
        budget_max_runtime_seconds=300,
        step_count=2,
        revision_state=revision_state,
        status="awaiting_authorization",
        activated_at=activated_at,
    )
    session.add(plan)
    session.flush()
    return plan


def _make_step(
    session: Session,
    plan: Plan,
    fx: dict[str, Any],
    *,
    step_id: str = "draft",
    step_order: int = 0,
    call_role: str = "primary_write",
    depends_on: list[str] | None = None,
    operation_id: int | None = None,
    tool_contract_hash: str = _HEX_A,
) -> PlanStep:
    step = PlanStep(
        plan_row_id=plan.id,
        company_id=plan.company_id,
        request_id=plan.request_id,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=step_id,
        step_order=step_order,
        action_id="create_voucher",
        call_role=call_role,
        service_id=fx["svc_id"],
        capability_id=fx["cap_id"],
        service_key="finance.vouchers",
        tool_contract_id="finance.vouchers.create",
        tool_contract_version="1.0.0",
        tool_contract_hash=tool_contract_hash,
        operation_id=operation_id,
        operation_key="finance:create_voucher:inv_001" if operation_id else None,
        operation_fingerprint=_HEX_B if operation_id else None,
        depends_on=[] if depends_on is None else depends_on,
        resource_scope=_scope(),
        argument_template={"invoice_ref": "inv_001"},
        allowed_input_fields=["invoice_ref"],
        allowed_output_fields=["voucher_id"],
        completion_condition={"validator": "ok"},
        estimated_calls=1,
        estimated_cost_units=Decimal("1.00"),
        timeout_seconds=60,
    )
    session.add(step)
    session.flush()
    return step


@pytest.fixture
def clean_db(test_db_url: str) -> Engine:
    engine = create_engine(test_db_url)
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    try:
        yield engine
    finally:
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
        engine.dispose()


def test_db_plans_steps_bindings_and_cumulative_budget(clean_db: Engine) -> None:
    with Session(clean_db) as session:
        fx = _seed_fixtures(session)

        # Reject future input_revision
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                _make_plan(session, fx, input_revision=2)

        # Reject cross-company owner_employee_id
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                bad = Plan(
                    plan_id="plan_p41_0001",
                    company_id=fx["company_a"],
                    request_id=fx["req_id"],
                    revision=1,
                    input_revision=1,
                    plan_hash=f"sha256:{_HEX_A}",
                    canonical_plan={"v": 1},
                    requester_principal_id=principal_ref("prin", fx["emp_a1"]),
                    requester_employee_id=fx["emp_a1"],
                    owner_principal_id=principal_ref("prin", fx["emp_b1"]),
                    owner_employee_id=fx["emp_b1"],
                    budget_max_steps=10,
                    budget_max_calls=3,
                    budget_max_cost_units=Decimal("10.00"),
                    budget_max_runtime_seconds=300,
                    step_count=1,
                )
                session.add(bad)
                session.flush()

        # Create rev 1 (active) and rev 2 (pending) sharing plan_id
        p1 = _make_plan(
            session, fx, revision=1, max_calls=3, max_cost=Decimal("10.00"),
            revision_state="active", activated_at=_NOW,
        )
        # Reject second plan_id for same request
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                _make_plan(session, fx, plan_id="plan_p41_other", revision=2)

        p2 = _make_plan(
            session, fx, revision=2, max_calls=3, max_cost=Decimal("10.00"),
            revision_state="pending",
        )

        # At most one active revision per request
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE plans SET revision_state = 'active', activated_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": p2.id},
                )

        # Plan content immutable & delete denied
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text("UPDATE plans SET plan_hash = :h WHERE id = :id"),
                    {"h": f"sha256:{_HEX_C}", "id": p1.id},
                )
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(text("DELETE FROM plans WHERE id = :id"), {"id": p1.id})

        # Steps: unique (plan_id, revision, step_id), reject self-dep & contract drift
        s1 = _make_step(session, p1, fx, step_id="draft", step_order=0, operation_id=fx["op_id"])
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                _make_step(session, p1, fx, step_id="draft", step_order=1)
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                _make_step(session, p1, fx, step_id="loop", step_order=1, depends_on=["loop"])
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                _make_step(
                    session, p1, fx, step_id="drift", step_order=1, tool_contract_hash=_HEX_C
                )

        # Step completely immutable
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text("UPDATE plan_steps SET timeout_seconds = 99 WHERE id = :id"),
                    {"id": s1.id},
                )
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(text("DELETE FROM plan_steps WHERE id = :id"), {"id": s1.id})

        s2 = _make_step(session, p2, fx, step_id="draft", step_order=0, operation_id=fx["op_id"])

        # Step-Task binding constraints
        # Cross-company task rejected
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanStepTask(
                        company_id=p1.company_id,
                        request_id=p1.request_id,
                        plan_row_id=p1.id,
                        plan_id=p1.plan_id,
                        revision=p1.revision,
                        step_row_id=s1.id,
                        step_id=s1.step_id,
                        task_id=fx["tb"],
                        call_role="primary_write",
                    )
                )
                session.flush()

        # Bind t1 -> s1 (active)
        b1 = PlanStepTask(
            company_id=p1.company_id,
            request_id=p1.request_id,
            plan_row_id=p1.id,
            plan_id=p1.plan_id,
            revision=p1.revision,
            step_row_id=s1.id,
            step_id=s1.step_id,
            task_id=fx["t1"],
            call_role="primary_write",
        )
        session.add(b1)
        session.flush()

        # Same task cannot belong to another step
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanStepTask(
                        company_id=p2.company_id,
                        request_id=p2.request_id,
                        plan_row_id=p2.id,
                        plan_id=p2.plan_id,
                        revision=p2.revision,
                        step_row_id=s2.id,
                        step_id=s2.step_id,
                        task_id=fx["t1"],
                        call_role="primary_write",
                    )
                )
                session.flush()

        # At most one active binding per step
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanStepTask(
                        company_id=p1.company_id,
                        request_id=p1.request_id,
                        plan_row_id=p1.id,
                        plan_id=p1.plan_id,
                        revision=p1.revision,
                        step_row_id=s1.id,
                        step_id=s1.step_id,
                        task_id=fx["t2"],
                        call_role="primary_write",
                    )
                )
                session.flush()

        # Cannot unbind/transfer or delete binding
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text("UPDATE plan_step_tasks SET task_id = :tid WHERE id = :id"),
                    {"tid": fx["t2"], "id": b1.id},
                )
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text("DELETE FROM plan_step_tasks WHERE id = :id"),
                    {"id": b1.id},
                )

        # Ledger: charge 2 calls (cost 6.00) on rev 1
        session.add(
            PlanBudgetLedger(
                call_id="call_p41_0001",
                company_id=p1.company_id,
                request_id=p1.request_id,
                plan_row_id=p1.id,
                plan_id=p1.plan_id,
                revision=p1.revision,
                step_row_id=s1.id,
                step_id=s1.step_id,
                task_id=fx["t1"],
                call_role="primary_write",
                attempt=1,
                cost_units=Decimal("4.00"),
            )
        )
        session.flush()

        # Duplicate call_id rejected
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanBudgetLedger(
                        call_id="call_p41_0001",
                        company_id=p1.company_id,
                        request_id=p1.request_id,
                        plan_row_id=p1.id,
                        plan_id=p1.plan_id,
                        revision=p1.revision,
                        step_row_id=s1.id,
                        step_id=s1.step_id,
                        task_id=fx["t1"],
                        call_role="primary_write",
                        attempt=2,
                        cost_units=Decimal("1.00"),
                    )
                )
                session.flush()

        # Deactivate b1, then bind replacement t2 on s1 keeping replaces_binding_id
        b1.binding_status = "superseded"
        b1.deactivation_reason = "replaced_after_timeout"
        b1.deactivated_at = _NOW
        session.flush()

        # Reactivating inactive binding rejected
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE plan_step_tasks "
                        "SET binding_status = 'active', deactivation_reason = NULL, deactivated_at = NULL "
                        "WHERE id = :id"
                    ),
                    {"id": b1.id},
                )

        b2 = PlanStepTask(
            company_id=p1.company_id,
            request_id=p1.request_id,
            plan_row_id=p1.id,
            plan_id=p1.plan_id,
            revision=p1.revision,
            step_row_id=s1.id,
            step_id=s1.step_id,
            task_id=fx["t2"],
            call_role="primary_write",
            replaces_binding_id=b1.id,
        )
        session.add(b2)
        session.flush()

        # Charge 2nd call on rev 1 (total 2 calls, cost 6.00)
        session.add(
            PlanBudgetLedger(
                call_id="call_p41_0002",
                company_id=p1.company_id,
                request_id=p1.request_id,
                plan_row_id=p1.id,
                plan_id=p1.plan_id,
                revision=p1.revision,
                step_row_id=s1.id,
                step_id=s1.step_id,
                task_id=fx["t2"],
                call_role="primary_write",
                attempt=1,
                cost_units=Decimal("2.00"),
            )
        )
        session.flush()

        # Cross-step replaces_binding_id rejected
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanStepTask(
                        company_id=p2.company_id,
                        request_id=p2.request_id,
                        plan_row_id=p2.id,
                        plan_id=p2.plan_id,
                        revision=p2.revision,
                        step_row_id=s2.id,
                        step_id=s2.step_id,
                        task_id=fx["t3"],
                        call_role="primary_write",
                        replaces_binding_id=b1.id,
                    )
                )
                session.flush()

        # Charging inactive (pending) rev 2 rejected
        b3 = PlanStepTask(
            company_id=p2.company_id,
            request_id=p2.request_id,
            plan_row_id=p2.id,
            plan_id=p2.plan_id,
            revision=p2.revision,
            step_row_id=s2.id,
            step_id=s2.step_id,
            task_id=fx["t3"],
            call_role="primary_write",
        )
        session.add(b3)
        session.flush()

        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanBudgetLedger(
                        call_id="call_p41_0003",
                        company_id=p2.company_id,
                        request_id=p2.request_id,
                        plan_row_id=p2.id,
                        plan_id=p2.plan_id,
                        revision=p2.revision,
                        step_row_id=s2.id,
                        step_id=s2.step_id,
                        task_id=fx["t3"],
                        call_role="primary_write",
                        attempt=1,
                        cost_units=Decimal("1.00"),
                    )
                )
                session.flush()

        # Supersede rev 1 and activate rev 2 (same budget cap: 3 calls / 10.00 cost)
        p1.revision_state = "superseded"
        p1.superseded_by_revision = 2
        p1.superseded_at = _NOW
        session.flush()

        # Superseded revision is frozen and cannot revert
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE plans SET revision_state = 'active', superseded_at = NULL, "
                        "superseded_by_revision = NULL WHERE id = :id"
                    ),
                    {"id": p1.id},
                )

        p2.revision_state = "active"
        p2.activated_at = _NOW
        session.flush()

        # Cost over cumulative cap across revisions rejected (6.00 + 4.01 > 10.00)
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanBudgetLedger(
                        call_id="call_p41_0003_bad",
                        company_id=p2.company_id,
                        request_id=p2.request_id,
                        plan_row_id=p2.id,
                        plan_id=p2.plan_id,
                        revision=p2.revision,
                        step_row_id=s2.id,
                        step_id=s2.step_id,
                        task_id=fx["t3"],
                        call_role="primary_write",
                        attempt=1,
                        cost_units=Decimal("4.01"),
                    )
                )
                session.flush()

        # 3rd cumulative call within cost cap succeeds (6.00 + 4.00 == 10.00)
        session.add(
            PlanBudgetLedger(
                call_id="call_p41_0003",
                company_id=p2.company_id,
                request_id=p2.request_id,
                plan_row_id=p2.id,
                plan_id=p2.plan_id,
                revision=p2.revision,
                step_row_id=s2.id,
                step_id=s2.step_id,
                task_id=fx["t3"],
                call_role="primary_write",
                attempt=1,
                cost_units=Decimal("4.00"),
            )
        )
        session.flush()

        # 4th cumulative call across revisions rejected (3 + 1 > 3)
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanBudgetLedger(
                        call_id="call_p41_0004",
                        company_id=p2.company_id,
                        request_id=p2.request_id,
                        plan_row_id=p2.id,
                        plan_id=p2.plan_id,
                        revision=p2.revision,
                        step_row_id=s2.id,
                        step_id=s2.step_id,
                        task_id=fx["t3"],
                        call_role="primary_write",
                        attempt=2,
                        cost_units=Decimal("0.00"),
                    )
                )
                session.flush()

        # Ledger rows are completely immutable
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text("UPDATE plan_budget_ledger SET cost_units = 0 WHERE call_id = 'call_p41_0003'")
                )
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.execute(
                    text("DELETE FROM plan_budget_ledger WHERE call_id = 'call_p41_0003'")
                )

        # Ensure business_operation_tasks call_role conflict is rejected on binding
        session.add(
            BusinessOperationTask(
                company_id=fx["company_a"],
                operation_id=fx["op_id"],
                request_id=fx["req_id"],
                task_id=fx["t4"],
                call_role="verify_readback",
                verification_round=1,
            )
        )
        session.flush()
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    PlanStepTask(
                        company_id=p2.company_id,
                        request_id=p2.request_id,
                        plan_row_id=p2.id,
                        plan_id=p2.plan_id,
                        revision=p2.revision,
                        step_row_id=s2.id,
                        step_id=s2.step_id,
                        task_id=fx["t4"],
                        call_role="primary_write",
                    )
                )
                session.flush()
        session.commit()


def test_migration_0026_downgrade_protects_non_empty_and_resets_via_truncate(
    test_db_url: str,
) -> None:
    cfg = alembic_config()
    engine = create_engine(test_db_url)
    try:
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)

        with Session(engine) as session:
            fx = _seed_fixtures(session)
            _make_plan(session, fx)
            session.commit()

        # Downgrade must refuse while plans rows exist
        with pytest.raises(RuntimeError, match="cannot downgrade 0026_static_dag"):
            command.downgrade(cfg, "0025_outbox_leases")

        # Existing test cleanup (TRUNCATE ... CASCADE) clears immutable tables cleanly
        reset_business_state(engine)
        with engine.connect() as conn:
            for table in P4_1_TABLES:
                assert conn.scalar(text(f"SELECT count(*) FROM {table}")) == 0

        # Empty downgrade -> upgrade succeeds
        command.downgrade(cfg, "0025_outbox_leases")
        assert P4_1_TABLES.isdisjoint(set(inspect(engine).get_table_names()))

        command.upgrade(cfg, "0026_static_dag")
        assert P4_1_TABLES.issubset(set(inspect(engine).get_table_names()))
    finally:
        command.upgrade(cfg, "head")
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
        engine.dispose()
