"""Pure unit tests for Phase 3 · P3-1 (no PostgreSQL required).

Covers:
1. Policy-version-driven dual-gate order resolution (v1.x -> confirm_then_approve,
   v2.x+ -> approve_then_confirm, explicit dual_gate_order override, invalid
   values / missing versions fail closed).
2. State machine v1.1.0 contract & T74 (queued -> awaiting_confirmation) guard
   matrix, including T65 compatibility (attempt >= 1 allowed when no open
   attempt / no committed call intent / unconsumed confirmation / no in-flight
   call / not cancelled / grant revoked / approval valid).
3. Static AST/source verification of Alembic migration 0023_p3_1_reconfirm_event
   (down_revision == 0022_attempt_side_effect_ev, ACCESS EXCLUSIVE lock,
   confirmation.reissue_required in ck_task_events_event_type_allowed,
   pre-adoption downgrade guard).
"""

from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path

import pytest

from app.governance.errors import PolicyError
from app.governance.policies import (
    DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
    DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE,
    DUAL_GATE_ORDERS,
    parse_policy_document,
    resolve_dual_gate_order,
)
from app.tasks.errors import TaskError
from app.tasks.models import _EVENT_TYPES
from app.tasks.state_machine import (
    STATE_MACHINE_VERSION,
    TRANSITIONS,
    TransitionContext,
    check_transition,
    find_transition,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _minimal_policy_doc(
    *, version: str = "1.0.0", dual_gate_order: object | None = None
) -> dict:
    doc: dict = {
        "policy_set_id": "polset_p3_1_pure",
        "version": version,
        "default_effect": "deny",
        "hard_denies": [],
        "rules": [
            {
                "rule_id": "submit_self",
                "capability": "expense.submit@1.0.0",
                "required_permissions": [],
                "allowed_scope_types": ["self"],
                "required_confirmation": True,
                "required_approval": True,
                "ttl_seconds": 900,
                "max_calls": 1,
                "max_runtime_seconds": 300,
            }
        ],
    }
    if dual_gate_order is not None:
        doc["dual_gate_order"] = dual_gate_order
    return doc


# ---------------------------------------------------------------------------
# 1. Policy version -> dual_gate_order resolution (fail closed)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("1.0.0", DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE),
        ("1.2.3", DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE),
        ("1.99.0", DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE),
        ("2.0.0", DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM),
        ("2.1.0", DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM),
        ("3.0.0", DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM),
    ],
)
def test_resolve_dual_gate_order_by_policy_version(
    version: str, expected: str
) -> None:
    assert resolve_dual_gate_order(version) == expected


@pytest.mark.parametrize(
    "bad_version",
    [None, "", "   ", "0.9.0", "v1.0.0", "v2.0.0", "1.99.0-rc1", "latest", "abc.1.0", "-1.0.0"],
)
def test_resolve_dual_gate_order_fails_closed_on_missing_or_invalid_version(
    bad_version: object,
) -> None:
    with pytest.raises(PolicyError) as exc:
        resolve_dual_gate_order(bad_version)  # type: ignore[arg-type]
    assert exc.value.reason_code == "policy_version_invalid"


def test_parse_policy_document_sets_dual_gate_order_and_rejects_invalid_values() -> None:
    doc_v1 = parse_policy_document(_minimal_policy_doc(version="1.0.0"))
    assert doc_v1.dual_gate_order == DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE

    doc_v2 = parse_policy_document(_minimal_policy_doc(version="2.0.0"))
    assert doc_v2.dual_gate_order == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM

    # Matching explicit dual_gate_order is allowed by default.
    assert (
        parse_policy_document(
            _minimal_policy_doc(
                version="1.5.0",
                dual_gate_order=DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE,
            )
        ).dual_gate_order
        == DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE
    )
    assert (
        parse_policy_document(
            _minimal_policy_doc(
                version="2.0.0",
                dual_gate_order=DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
            )
        ).dual_gate_order
        == DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM
    )

    # Contradictory dual_gate_order fails closed by default (B1); only explicit
    # rollback / internal persisted-rollback paths pass allow_order_override=True.
    for ver, order in (
        ("1.5.0", DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM),
        ("2.0.0", DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE),
    ):
        with pytest.raises(PolicyError) as contradict_exc:
            parse_policy_document(
                _minimal_policy_doc(version=ver, dual_gate_order=order)
            )
        assert contradict_exc.value.reason_code == "policy_version_invalid"

        overridden = parse_policy_document(
            _minimal_policy_doc(version=ver, dual_gate_order=order),
            allow_order_override=True,
        )
        assert overridden.dual_gate_order == order

    # Invalid dual_gate_order fails closed even with allow_order_override=True.
    for bad in ("invalid_order", "", 123, ["approve_then_confirm"]):
        with pytest.raises(PolicyError) as exc:
            parse_policy_document(
                _minimal_policy_doc(version="2.0.0", dual_gate_order=bad),
                allow_order_override=True,
            )
        assert exc.value.reason_code == "policy_version_invalid"

    assert DUAL_GATE_ORDERS == frozenset(
        {
            DUAL_GATE_ORDER_CONFIRM_THEN_APPROVE,
            DUAL_GATE_ORDER_APPROVE_THEN_CONFIRM,
        }
    )


def test_rfc3339_preserves_subsecond_precision_for_same_second_ordering() -> None:
    from datetime import datetime, timezone

    from app.governance.pdp import _rfc3339 as pdp_rfc3339
    from app.tasks._service.core import _rfc3339 as core_rfc3339

    whole = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
    early = datetime(2026, 12, 27, 10, 0, 0, 100000, tzinfo=timezone.utc)
    late = datetime(2026, 12, 27, 10, 0, 0, 900000, tzinfo=timezone.utc)

    for fn in (pdp_rfc3339, core_rfc3339):
        assert fn(whole) == "2026-12-27T10:00:00Z"
        assert fn(early) == "2026-12-27T10:00:00.100000Z"
        assert fn(late) == "2026-12-27T10:00:00.900000Z"
        assert fn(early) < fn(late)


# ---------------------------------------------------------------------------
# 2. State machine v1.1.0 & T74 guard matrix (including T65 attempt >= 1)
# ---------------------------------------------------------------------------


def _t74_base_context(**overrides: object) -> TransitionContext:
    base = replace(
        TransitionContext.permissive(),
        attempt=0,
        attempt_open=False,
        no_committed_call_intent=True,
        confirmation_unconsumed=True,
        no_in_flight_call=True,
        not_cancelled=True,
        grant_revoked=True,
        approval_required=True,
        approval_valid=True,
    )
    return replace(base, **overrides)  # type: ignore[arg-type]


def test_t74_present_in_v1_1_0_and_allows_attempt_ge_1_for_t65_requeue() -> None:
    assert STATE_MACHINE_VERSION == "1.1.0"
    assert "confirmation.reissue_required" in _EVENT_TYPES
    t74 = find_transition(
        "queued", "confirmation.reissue_required", "awaiting_confirmation"
    )
    assert t74 is not None
    assert t74.id == "T74"

    # attempt == 0 succeeds
    assert (
        check_transition(
            "queued",
            "confirmation.reissue_required",
            "awaiting_confirmation",
            _t74_base_context(attempt=0),
        ).id
        == "T74"
    )
    # T65 retry-requeued task (attempt >= 1) MUST also succeed when all
    # execution/call/cancellation/grant/approval guards hold.
    for attempt_num in (1, 2, 3):
        checked = check_transition(
            "queued",
            "confirmation.reissue_required",
            "awaiting_confirmation",
            _t74_base_context(attempt=attempt_num),
        )
        assert checked.id == "T74"

    # When approval is not required, approval_valid=False does not block T74.
    assert (
        check_transition(
            "queued",
            "confirmation.reissue_required",
            "awaiting_confirmation",
            _t74_base_context(approval_required=False, approval_valid=False),
        ).id
        == "T74"
    )


@pytest.mark.parametrize(
    ("overrides", "expected_code"),
    [
        ({"attempt_open": True}, "task_active_attempt_unreconciled"),
        ({"no_committed_call_intent": False}, "task_reconcile_evidence_missing"),
        ({"confirmation_unconsumed": False}, "replay_detected"),
        ({"no_in_flight_call": False}, "task_active_attempt_unreconciled"),
        ({"not_cancelled": False}, "task_invalid_transition"),
        ({"grant_revoked": False}, "grant_revoked"),
        ({"approval_required": True, "approval_valid": False}, "approval_missing"),
    ],
)
def test_t74_guards_reject_every_unsafe_condition(
    overrides: dict[str, object], expected_code: str
) -> None:
    with pytest.raises(TaskError) as exc:
        check_transition(
            "queued",
            "confirmation.reissue_required",
            "awaiting_confirmation",
            _t74_base_context(**overrides),
        )
    assert exc.value.reason_code == expected_code


# ---------------------------------------------------------------------------
# 3. Migration 0023 static contract verification
# ---------------------------------------------------------------------------


def test_migration_0023_static_contract() -> None:
    mig_path = (
        REPO_ROOT / "migrations" / "versions" / "0023_p3_1_reconfirm_event_type.py"
    )
    assert mig_path.exists(), "migration 0023 file missing"
    src = mig_path.read_text(encoding="utf-8")
    tree = ast.parse(src)

    assignments: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and isinstance(
                    node.value, ast.Constant
                ):
                    assignments[target.id] = node.value.value
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and isinstance(
                node.value, ast.Constant
            ):
                assignments[node.target.id] = node.value.value

    assert assignments.get("revision") == "0023_p3_1_reconfirm_event"
    assert assignments.get("down_revision") == "0022_attempt_side_effect_ev"
    assert "confirmation.reissue_required" in src
    assert "ck_task_events_event_type_allowed" in src
    assert "LOCK TABLE public.task_events IN ACCESS EXCLUSIVE MODE" in src
    assert "cannot downgrade 0023_p3_1_reconfirm_event" in src
    assert len(TRANSITIONS) == 73
