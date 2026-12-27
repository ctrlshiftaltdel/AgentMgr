"""Pure unit tests for Phase 2 · P2-3 per-attempt side-effect evidence contract.

Runs without PostgreSQL so local verification covers all tri-state
``NONE`` / ``PRESENT`` / ``UNKNOWN`` resolution, boolean projection,
trusted-source validation, fail-closed ``evaluate_current_attempt_no_side_effects``,
and Alembic 0022 self-containment checks.
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.governance.principal import GovernancePrincipal
from app.tasks.errors import TaskError
from app.tasks.side_effects import (
    SIDE_EFFECT_CONCLUSIONS,
    SIDE_EFFECT_NONE,
    SIDE_EFFECT_PRESENT,
    SIDE_EFFECT_UNKNOWN,
    derive_trusted_evidence_source,
    evaluate_current_attempt_no_side_effects,
    is_trusted_evidence_source,
    normalize_side_effect_conclusion,
    project_side_effect_booleans,
    resolve_attempt_side_effect_conclusion,
    validate_side_effect_evidence_refs,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
VALID_REF = "evidence:reconcile_0001"


def _actor(principal_id: str = "emp:101") -> GovernancePrincipal:
    return GovernancePrincipal(
        principal_id=principal_id,
        principal_type="person",
        account_status="active",
        company_id=1,
        employee_id=101,
        service_identity_id=None,
        role_ids=(),
        identity_assurance="verified",
    )


def _attempt(**overrides) -> SimpleNamespace:
    base = {
        "attempt_number": 1,
        "call_id": "call_001",
        "ended_at": datetime.now(UTC),
        "stop_confirmed": True,
        "side_effect_conclusion": SIDE_EFFECT_NONE,
        "side_effect_evidence_source": "reconciler:emp:101",
        "side_effect_evidence_refs": [VALID_REF],
        "side_effect_operation_key": "op_key_1",
        "side_effect_operation_fingerprint": "fp_hash_1",
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def test_normalize_and_project_tri_state_booleans() -> None:
    assert SIDE_EFFECT_CONCLUSIONS == ("NONE", "PRESENT", "UNKNOWN")
    assert normalize_side_effect_conclusion(None) == SIDE_EFFECT_UNKNOWN
    assert normalize_side_effect_conclusion("none") == SIDE_EFFECT_NONE
    assert normalize_side_effect_conclusion(" Present ") == SIDE_EFFECT_PRESENT
    assert normalize_side_effect_conclusion("UNKNOWN") == SIDE_EFFECT_UNKNOWN

    with pytest.raises(TaskError) as exc:
        normalize_side_effect_conclusion("PARTIAL")
    assert exc.value.reason_code == "required_input_missing"

    # PRESENT MUST NEVER project no_side_effects=True even though reconciled=True.
    assert project_side_effect_booleans(SIDE_EFFECT_NONE) == (True, True)
    assert project_side_effect_booleans(SIDE_EFFECT_PRESENT) == (False, True)
    assert project_side_effect_booleans(SIDE_EFFECT_UNKNOWN) == (False, False)


def test_trusted_evidence_source_validation() -> None:
    assert is_trusted_evidence_source("reconciler:emp:101")
    assert is_trusted_evidence_source("execution_boundary:svc:1")
    assert is_trusted_evidence_source("system_recovery:company:1")
    assert is_trusted_evidence_source("human_reconciler:emp:99")
    assert is_trusted_evidence_source("provider_audit:stripe")

    for bad in (
        None,
        "",
        "   ",
        "reconciler:",
        "untrusted:emp:101",
        "caller:emp:101",
        "reconciler:has space",
        "reconciler:ctrl\x07char",
    ):
        assert not is_trusted_evidence_source(bad), f"expected untrusted: {bad!r}"

    actor = _actor("emp:42")
    assert derive_trusted_evidence_source(actor) == "reconciler:emp:42"
    # Non-privileged human actor cannot spoof another actor or arbitrary prefix.
    assert (
        derive_trusted_evidence_source(actor, explicit_source="human_reconciler:emp:42")
        == "human_reconciler:emp:42"
    )
    with pytest.raises(TaskError) as spoof_exc:
        derive_trusted_evidence_source(actor, explicit_source="provider_audit:erp")
    assert spoof_exc.value.reason_code == "task_reconcile_evidence_missing"
    with pytest.raises(TaskError) as other_actor_exc:
        derive_trusted_evidence_source(actor, explicit_source="reconciler:emp:999")
    assert other_actor_exc.value.reason_code == "task_reconcile_evidence_missing"
    # Service / system_recovery principal may specify trusted custom source.
    svc_actor = GovernancePrincipal(
        principal_id="svc:recovery",
        principal_type="service",
        account_status="active",
        company_id=1,
        employee_id=None,
        service_identity_id=None,
        role_ids=(),
        identity_assurance="verified",
    )
    assert (
        derive_trusted_evidence_source(svc_actor, explicit_source="provider_audit:erp")
        == "provider_audit:erp"
    )
    with pytest.raises(TaskError) as exc:
        derive_trusted_evidence_source(svc_actor, explicit_source="caller:spoofed")
    assert exc.value.reason_code == "task_reconcile_evidence_missing"


def test_validate_side_effect_evidence_refs() -> None:
    assert validate_side_effect_evidence_refs([], require_non_empty=False) == ()
    assert validate_side_effect_evidence_refs(
        [VALID_REF, "evidence:reconcile_0002"], require_non_empty=True
    ) == (VALID_REF, "evidence:reconcile_0002")
    with pytest.raises(TaskError) as dup_exc:
        validate_side_effect_evidence_refs([VALID_REF, VALID_REF], require_non_empty=True)
    assert dup_exc.value.reason_code == "evidence_missing"

    with pytest.raises(TaskError) as exc:
        validate_side_effect_evidence_refs([], require_non_empty=True)
    assert exc.value.reason_code == "evidence_missing"

    with pytest.raises(TaskError) as exc:
        validate_side_effect_evidence_refs("evidence:bare_string", require_non_empty=True)  # type: ignore[arg-type]
    assert exc.value.reason_code == "evidence_missing"

    with pytest.raises(TaskError):
        validate_side_effect_evidence_refs(["not-a-valid-ref"], require_non_empty=True)


def test_resolve_attempt_side_effect_conclusion_fail_closed() -> None:
    # Stop-only evidence without explicit NONE resolves to UNKNOWN.
    assert (
        resolve_attempt_side_effect_conclusion(
            explicit_conclusion=None,
            stop_confirmed=True,
            has_valid_evidence=True,
        )
        == SIDE_EFFECT_UNKNOWN
    )

    # Explicit NONE requires both stop_confirmed and valid evidence.
    assert (
        resolve_attempt_side_effect_conclusion(
            explicit_conclusion=SIDE_EFFECT_NONE,
            stop_confirmed=True,
            has_valid_evidence=True,
        )
        == SIDE_EFFECT_NONE
    )
    with pytest.raises(TaskError) as exc_stop:
        resolve_attempt_side_effect_conclusion(
            explicit_conclusion=SIDE_EFFECT_NONE,
            stop_confirmed=False,
            has_valid_evidence=True,
        )
    assert exc_stop.value.reason_code == "stop_not_confirmed"

    with pytest.raises(TaskError) as exc_ev:
        resolve_attempt_side_effect_conclusion(
            explicit_conclusion=SIDE_EFFECT_NONE,
            stop_confirmed=True,
            has_valid_evidence=False,
        )
    assert exc_ev.value.reason_code == "evidence_missing"

    # Explicit PRESENT requires valid evidence; never downgrades to NONE.
    assert (
        resolve_attempt_side_effect_conclusion(
            explicit_conclusion=SIDE_EFFECT_PRESENT,
            stop_confirmed=True,
            has_valid_evidence=True,
        )
        == SIDE_EFFECT_PRESENT
    )
    with pytest.raises(TaskError) as exc_pres:
        resolve_attempt_side_effect_conclusion(
            explicit_conclusion=SIDE_EFFECT_PRESENT,
            stop_confirmed=True,
            has_valid_evidence=False,
        )
    assert exc_pres.value.reason_code == "evidence_missing"


def test_evaluate_current_attempt_no_side_effects_contract() -> None:
    # attempt == 0 has no prior attempt side effects.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=0, attempt_row=None
    ) == (True, SIDE_EFFECT_NONE, None)

    # Happy path: current attempt closed, stopped, NONE, trusted source, valid refs, matching keys.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(),
        result_doc={"side_effect_conclusion": SIDE_EFFECT_NONE},
        expected_operation_key="op_key_1",
        expected_operation_fingerprint="fp_hash_1",
    ) == (True, SIDE_EFFECT_NONE, None)

    # Stale attempt evidence (attempt 1 row while task is at attempt 2) -> UNKNOWN.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=2,
        attempt_row=_attempt(attempt_number=1),
    ) == (False, SIDE_EFFECT_UNKNOWN, "attempt_mismatch")

    # PRESENT conclusion -> False / PRESENT even if result_doc says side_effects_reconciled=True.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_conclusion=SIDE_EFFECT_PRESENT),
        result_doc={"side_effects_reconciled": True, "no_side_effects": True},
    ) == (False, SIDE_EFFECT_PRESENT, "side_effects_present")

    # UNKNOWN conclusion -> False / UNKNOWN.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_conclusion=SIDE_EFFECT_UNKNOWN),
    ) == (False, SIDE_EFFECT_UNKNOWN, "conclusion_not_none")

    # Untrusted source -> False / UNKNOWN.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_evidence_source="caller:spoof"),
    ) == (False, SIDE_EFFECT_UNKNOWN, "untrusted_evidence_source")

    # Empty or invalid evidence refs -> False / UNKNOWN.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_evidence_refs=[]),
    ) == (False, SIDE_EFFECT_UNKNOWN, "invalid_evidence_refs")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_evidence_refs=["bad-ref"]),
    ) == (False, SIDE_EFFECT_UNKNOWN, "invalid_evidence_refs")

    # Open or unstopped attempt -> False / UNKNOWN.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(ended_at=None),
    ) == (False, SIDE_EFFECT_UNKNOWN, "attempt_not_stopped")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(stop_confirmed=False),
    ) == (False, SIDE_EFFECT_UNKNOWN, "attempt_not_stopped")

    # Conflicting result_doc -> False / UNKNOWN.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(),
        result_doc={"side_effect_conclusion": SIDE_EFFECT_PRESENT},
    ) == (False, SIDE_EFFECT_UNKNOWN, "conflicting_result_conclusion")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(),
        result_doc={"reconcile_outcome": "completed"},
    ) == (False, SIDE_EFFECT_UNKNOWN, "conflicting_reconcile_outcome")

    # Business operation key / digest / call_id mismatch or missing -> False / UNKNOWN.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_operation_key="other_op"),
        expected_operation_key="op_key_1",
    ) == (False, SIDE_EFFECT_UNKNOWN, "operation_key_mismatch")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_operation_key=None),
        expected_operation_key="op_key_1",
    ) == (False, SIDE_EFFECT_UNKNOWN, "operation_key_mismatch")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_operation_fingerprint="other_fp"),
        expected_operation_fingerprint="fp_hash_1",
    ) == (False, SIDE_EFFECT_UNKNOWN, "operation_fingerprint_mismatch")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(side_effect_operation_fingerprint=None),
        expected_operation_fingerprint="fp_hash_1",
    ) == (False, SIDE_EFFECT_UNKNOWN, "operation_fingerprint_mismatch")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(call_id="call_other"),
        expected_call_id="call_001",
    ) == (False, SIDE_EFFECT_UNKNOWN, "call_id_mismatch")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(call_id=None),
        expected_call_id="call_001",
    ) == (False, SIDE_EFFECT_UNKNOWN, "call_id_mismatch")
    # B2.2: multi-call attempt fails closed even when attempt.call_id is reconciled.
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(call_id="call_001"),
        recorded_call_ids=["call_001", "call_002"],
    ) == (False, SIDE_EFFECT_UNKNOWN, "multi_call_unreconciled")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(call_id="call_001"),
        recorded_call_ids=["call_other"],
    ) == (False, SIDE_EFFECT_UNKNOWN, "call_id_mismatch")
    assert evaluate_current_attempt_no_side_effects(
        task_attempt_number=1,
        attempt_row=_attempt(call_id="call_001"),
        recorded_call_ids=["call_001"],
    ) == (True, SIDE_EFFECT_NONE, None)


def test_0022_migration_is_self_contained() -> None:
    mig_path = (
        REPO_ROOT
        / "migrations"
        / "versions"
        / "0022_attempt_side_effect_evidence.py"
    )
    source = mig_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    offenders = [name for name in imported if name == "app" or name.startswith("app.")]
    assert offenders == [], f"0022 must not import application code: {offenders}"

    rev_val: str | None = None
    down_val: str | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "revision":
                    rev_val = ast.literal_eval(node.value)
                elif isinstance(target, ast.Name) and target.id == "down_revision":
                    down_val = ast.literal_eval(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == "revision" and node.value is not None:
                rev_val = ast.literal_eval(node.value)
            elif node.target.id == "down_revision" and node.value is not None:
                down_val = ast.literal_eval(node.value)

    assert rev_val == "0022_attempt_side_effect_ev"
    assert len(rev_val) <= 32
    assert down_val == "0021_task_lease_fencing"
    # M3 / NEW-L1: downgrade() AST must inspect all 8 added columns in both
    # offline (as_sql) and online SQL guard literals.
    downgrade_fn = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "downgrade"
    )
    downgrade_guard_sqls = [
        node.value
        for node in ast.walk(downgrade_fn)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and "SELECT " in node.value.upper()
        and "task_attempts" in node.value
        and "side_effect_conclusion" in node.value
    ]
    assert len(downgrade_guard_sqls) >= 2, (
        f"expected offline and online downgrade SQL guards, found {len(downgrade_guard_sqls)}"
    )
    for sql_literal in downgrade_guard_sqls:
        for col in (
            "side_effect_conclusion",
            "call_id",
            "side_effect_evidence_refs",
            "side_effect_evidence_source",
            "side_effect_reconciled_by",
            "side_effect_reconciled_at",
            "side_effect_operation_key",
            "side_effect_operation_fingerprint",
        ):
            assert col in sql_literal, f"missing {col} in 0022 downgrade SQL guard"
