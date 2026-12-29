"""Tests for P4-2 (#200): strict cross-step output references & envelope binding."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.governance.policies import payload_hash
from app.plans.dag import (
    MAX_EXPANDED_STEPS,
    DagValidationError,
    expand_action_calls,
    extract_step_input_refs,
    is_step_output_ref,
    validate_and_normalize_plan_dag,
)
from app.plans.execution import _resolve_plan_step_envelope, plan_task_payload
from app.tasks.errors import TaskError

_HEX_A = "a" * 64
_HEX_B = "b" * 64
_HASH_A = f"sha256:{_HEX_A}"


def _scope(classifications: list[str] | None = None) -> dict[str, Any]:
    return {
        "scope_type": "connector",
        "resource_ids": [],
        "connector_ids": ["conn_internal_reimbursement"],
        "exclude_resource_ids": [],
        "data_classifications": classifications or ["internal"],
    }


def _step(
    step_id: str,
    *,
    call_role: str = "primary_write",
    depends_on: list[str] | None = None,
    argument_template: dict[str, Any] | None = None,
    allowed_input_fields: list[str] | None = None,
    allowed_output_fields: list[str] | None = None,
    contract_id: str = "reimbursement.claim.create_and_submit",
) -> dict[str, Any]:
    return {
        "step_id": step_id,
        "action_id": contract_id,
        "call_role": call_role,
        "service_key": "internal_reimbursement",
        "tool_contract_id": contract_id,
        "tool_contract_version": "1.0.0",
        "tool_contract_hash": _HEX_A,
        "depends_on": [] if depends_on is None else depends_on,
        "resource_scope": _scope(),
        "argument_template": (
            {"currency": "CNY"} if argument_template is None else argument_template
        ),
        "allowed_input_fields": (
            [] if allowed_input_fields is None else allowed_input_fields
        ),
        "allowed_output_fields": (
            [] if allowed_output_fields is None else allowed_output_fields
        ),
        "completion_condition": {"completion_criteria": []},
        "operation_key": "internal_reimbursement:claim.create_and_submit:op1",
        "operation_fingerprint": _HEX_B,
        "estimated_calls": 1,
        "estimated_cost_units": "1",
        "timeout_seconds": 60,
    }


def _plan(steps: list[dict[str, Any]] | tuple[Any, ...]) -> dict[str, Any]:
    return {
        "company_id": 1,
        "plan_id": "plan_p42_test_001",
        "revision": 1,
        "input_revision": 1,
        "requester_principal_id": "prin_0001",
        "owner_principal_id": "prin_0001",
        "deadline_at": "2026-12-30T12:00:00Z",
        "budget": {
            "max_steps": MAX_EXPANDED_STEPS,
            "max_calls": 10,
            "max_cost_units": "20",
            "max_runtime_seconds": 600,
        },
        "steps": list(steps),
    }


def _fake_plan() -> Any:
    return SimpleNamespace(
        plan_id="plan_p42_test_001",
        revision=1,
        plan_hash=_HASH_A,
        input_revision=1,
    )


def _fake_step(argument_template: dict[str, Any]) -> Any:
    return SimpleNamespace(
        step_id="read_claim",
        service_key="internal_reimbursement",
        tool_contract_hash=_HEX_A,
        resource_scope=_scope(),
        argument_template=argument_template,
    )


# ---------------------------------------------------------------------------
# Static DAG positive tests
# ---------------------------------------------------------------------------


def test_dag_accepts_direct_whitelisted_top_level_output_ref() -> None:
    create = _step(
        "create_claim",
        allowed_output_fields=["claim_id"],
    )
    read = _step(
        "read_claim",
        call_role="verify_readback",
        contract_id="reimbursement.claim.read",
        depends_on=["create_claim"],
        argument_template={
            "claim_id": {"source_step": "create_claim", "output_field": "claim_id"}
        },
        allowed_input_fields=["claim_id"],
    )

    dag = validate_and_normalize_plan_dag(_plan([read, create]))
    assert [s.step_id for s in dag.ordered_steps] == ["create_claim", "read_claim"]
    read_step = dag.ordered_steps[1]
    assert extract_step_input_refs(read_step.argument_template) == (
        ("claim_id", "create_claim", "claim_id"),
    )
    assert is_step_output_ref(read_step.argument_template["claim_id"]) is True
    assert extract_step_input_refs(dag.ordered_steps[0].argument_template) == ()

    # Changing whitelist or ref changes plan_hash.
    alt_read = dict(read)
    alt_read["allowed_input_fields"] = ["claim_id", "extra_field"]
    alt_dag = validate_and_normalize_plan_dag(_plan([create, alt_read]))
    assert alt_dag.plan_hash != dag.plan_hash


def test_dag_accepts_valid_ref_through_expand_action_calls() -> None:
    def _call(
        contract_id: str,
        *,
        args: dict[str, Any],
        allowed_in: list[str] | None = None,
        allowed_out: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "service_key": "internal_reimbursement",
            "tool_contract_id": contract_id,
            "tool_contract_version": "1.0.0",
            "tool_contract_hash": _HEX_A,
            "resource_scope": _scope(),
            "argument_template": args,
            "allowed_input_fields": allowed_in or [],
            "allowed_output_fields": allowed_out or [],
            "completion_condition": {"completion_criteria": []},
            "timeout_seconds": 60,
        }

    expanded = expand_action_calls(
        [
            {
                "action_id": "reimb",
                "calls": {
                    "primary_write": _call(
                        "reimbursement.claim.create_and_submit",
                        args={"currency": "CNY"},
                        allowed_out=["claim_id"],
                    ),
                    "verify_readback": _call(
                        "reimbursement.claim.read",
                        args={
                            "claim_id": {
                                "source_step": "reimb__primary_write",
                                "output_field": "claim_id",
                            }
                        },
                        allowed_in=["claim_id"],
                    ),
                },
            }
        ]
    )
    dag = validate_and_normalize_plan_dag(_plan(expanded))
    assert [s.step_id for s in dag.ordered_steps] == [
        "reimb__primary_write",
        "reimb__verify_readback",
    ]
    assert extract_step_input_refs(dag.ordered_steps[1].argument_template) == (
        ("claim_id", "reimb__primary_write", "claim_id"),
    )


# ---------------------------------------------------------------------------
# Static DAG negative tests
# ---------------------------------------------------------------------------


def test_dag_rejects_missing_whitelists_and_non_direct_dependencies() -> None:
    # Missing upstream allowed_output_fields
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan(
                [
                    _step("create_claim", allowed_output_fields=[]),
                    _step(
                        "read_claim",
                        depends_on=["create_claim"],
                        argument_template={
                            "claim_id": {
                                "source_step": "create_claim",
                                "output_field": "claim_id",
                            }
                        },
                        allowed_input_fields=["claim_id"],
                    ),
                ]
            )
        )
    assert exc.value.reason_code == "plan_cross_step_ref_rejected"
    assert exc.value.context["reason"] == "output_field_not_allowed"

    # Missing downstream allowed_input_fields
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan(
                [
                    _step("create_claim", allowed_output_fields=["claim_id"]),
                    _step(
                        "read_claim",
                        depends_on=["create_claim"],
                        argument_template={
                            "claim_id": {
                                "source_step": "create_claim",
                                "output_field": "claim_id",
                            }
                        },
                        allowed_input_fields=[],
                    ),
                ]
            )
        )
    assert exc.value.reason_code == "plan_cross_step_ref_rejected"
    assert exc.value.context["reason"] == "input_field_not_allowed"

    # Transitive (non-direct) dependency rejected
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan(
                [
                    _step("create_claim", allowed_output_fields=["claim_id"]),
                    _step("middle", depends_on=["create_claim"]),
                    _step(
                        "read_claim",
                        depends_on=["middle"],
                        argument_template={
                            "claim_id": {
                                "source_step": "create_claim",
                                "output_field": "claim_id",
                            }
                        },
                        allowed_input_fields=["claim_id"],
                    ),
                ]
            )
        )
    assert exc.value.reason_code == "plan_cross_step_ref_rejected"
    assert exc.value.context["reason"] == "not_direct_dependency"

    # Unrelated step reference rejected
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan(
                [
                    _step("create_claim", allowed_output_fields=["claim_id"]),
                    _step(
                        "read_claim",
                        depends_on=[],
                        argument_template={
                            "claim_id": {
                                "source_step": "create_claim",
                                "output_field": "claim_id",
                            }
                        },
                        allowed_input_fields=["claim_id"],
                    ),
                ]
            )
        )
    assert exc.value.reason_code == "plan_cross_step_ref_rejected"
    assert exc.value.context["reason"] == "not_direct_dependency"

    # Self reference rejected
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(
            _plan(
                [
                    _step(
                        "create_claim",
                        argument_template={
                            "claim_id": {
                                "source_step": "create_claim",
                                "output_field": "claim_id",
                            }
                        },
                        allowed_input_fields=["claim_id"],
                        allowed_output_fields=["claim_id"],
                    )
                ]
            )
        )
    assert exc.value.reason_code == "plan_cross_step_ref_rejected"


@pytest.mark.parametrize(
    ("target_field", "value", "expected_code"),
    [
        # Nested dict / list
        (
            "filter",
            {"claim_id": {"source_step": "create_claim", "output_field": "claim_id"}},
            "plan_cross_step_ref_rejected",
        ),
        (
            "claim_ids",
            [{"source_step": "create_claim", "output_field": "claim_id"}],
            "plan_cross_step_ref_rejected",
        ),
        # Non-exact ref shapes
        (
            "claim_id",
            {
                "source_step": "create_claim",
                "output_field": "claim_id",
                "default": 1,
            },
            "plan_cross_step_ref_rejected",
        ),
        ("claim_id", {"source_step": "create_claim"}, "plan_cross_step_ref_rejected"),
        (
            "claim_id",
            {"Source_Step": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        (
            "claim_id",
            {"sourceStep": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        (
            "claim_id",
            {"source_step": "create_claim", "output_field": 123},
            "plan_cross_step_ref_rejected",
        ),
        (
            "claim_id",
            {"source_step": " create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        # Root-level ref key
        ("source_step", "create_claim", "plan_cross_step_ref_rejected"),
        # Control / endpoint / identity target fields
        (
            "service_key",
            {"source_step": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        (
            "endpoint",
            {"source_step": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        (
            "tool_contract_hash",
            {"source_step": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        (
            "resource_scope",
            {"source_step": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        (
            "plan_context",
            {"source_step": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        (
            "step_outputs",
            {"source_step": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        (
            "owner_principal_id",
            {"source_step": "create_claim", "output_field": "claim_id"},
            "plan_cross_step_ref_rejected",
        ),
        # Forbidden credential / temp URL fields
        (
            "access_token",
            {"source_step": "create_claim", "output_field": "claim_id"},
            "plan_forbidden_field",
        ),
        (
            "claim_id",
            {"source_step": "create_claim", "output_field": "access_token"},
            "plan_forbidden_field",
        ),
        # Template strings
        (
            "claim_id",
            "{{steps.create_claim.outputs.claim_id}}",
            "plan_cross_step_ref_rejected",
        ),
        (
            "claim_id",
            "${step_outputs.create_claim.claim_id}",
            "plan_cross_step_ref_rejected",
        ),
    ],
)
def test_dag_rejects_invalid_ref_shapes_controls_and_forbidden_fields(
    target_field: str,
    value: Any,
    expected_code: str,
) -> None:
    create = _step("create_claim", allowed_output_fields=["claim_id"])
    read = _step(
        "read_claim",
        depends_on=["create_claim"],
        argument_template={target_field: value},
        allowed_input_fields=[target_field],
    )
    with pytest.raises(DagValidationError) as exc:
        validate_and_normalize_plan_dag(_plan([create, read]))
    assert exc.value.reason_code == expected_code


# ---------------------------------------------------------------------------
# Envelope binding & resolve_plan_inputs contract tests
# ---------------------------------------------------------------------------


def test_plan_task_payload_preserves_p4_1_envelope_and_hashes_step_outputs() -> None:
    plan = _fake_plan()
    step = _fake_step({"currency": "CNY"})

    plain = plan_task_payload(plan, step)
    assert "step_outputs" not in plain["plan_context"]
    assert plan_task_payload(plan, step, step_outputs=[]) == plain

    meta_a = [
        {
            "input_field": "claim_id",
            "source_step": "create_claim",
            "output_field": "claim_id",
            "output_hash": f"sha256:{_HEX_A}",
            "call_id": "call_hub_0001",
        }
    ]
    meta_b = [{**meta_a[0], "output_hash": f"sha256:{_HEX_B}"}]
    env_a = plan_task_payload(
        plan, step, business_content={"claim_id": 42}, step_outputs=meta_a
    )
    env_b = plan_task_payload(
        plan, step, business_content={"claim_id": 42}, step_outputs=meta_b
    )
    assert env_a["plan_context"]["step_outputs"] == meta_a
    assert payload_hash(env_a) != payload_hash(env_b)


def test_resolve_plan_step_envelope_enforces_exact_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan = _fake_plan()
    static_step = _fake_step({"currency": "CNY"})
    ref_step = _fake_step(
        {
            "claim_id": {"source_step": "create_claim", "output_field": "claim_id"},
            "currency": "CNY",
        }
    )
    meta = [
        {
            "input_field": "claim_id",
            "source_step": "create_claim",
            "output_field": "claim_id",
            "output_hash": f"sha256:{_HEX_A}",
            "call_id": "call_hub_0001",
        }
    ]

    # Non-ref step keeps P4-1 envelope with no step_outputs key.
    monkeypatch.setattr(
        "app.plans.outputs.resolve_plan_inputs",
        lambda session, *, plan, step: ({"currency": "CNY"}, []),
    )
    content, out_meta, env = _resolve_plan_step_envelope(
        None,  # type: ignore[arg-type]
        plan=plan,
        step=static_step,
    )
    assert content == {"currency": "CNY"}
    assert out_meta == []
    assert "step_outputs" not in env["plan_context"]

    # Non-ref step rejects unexpected metadata.
    monkeypatch.setattr(
        "app.plans.outputs.resolve_plan_inputs",
        lambda session, *, plan, step: ({"currency": "CNY"}, meta),
    )
    with pytest.raises(TaskError) as exc:
        _resolve_plan_step_envelope(
            None,  # type: ignore[arg-type]
            plan=plan,
            step=static_step,
        )
    assert exc.value.reason_code == "payload_hash_mismatch"

    # Valid ref step resolves claim_id and preserves static currency.
    monkeypatch.setattr(
        "app.plans.outputs.resolve_plan_inputs",
        lambda session, *, plan, step: ({"claim_id": 42, "currency": "CNY"}, meta),
    )
    content, out_meta, env = _resolve_plan_step_envelope(
        None,  # type: ignore[arg-type]
        plan=plan,
        step=ref_step,
    )
    assert content == {"claim_id": 42, "currency": "CNY"}
    assert out_meta == meta
    assert env["plan_context"]["step_outputs"] == meta

    # Rejects injected control key, modified static arg, and unresolved ref value.
    for bad_result in (
        ({"claim_id": 42, "currency": "CNY", "service_key": "evil"}, meta),
        ({"claim_id": 42, "currency": "USD"}, meta),
        (
            {
                "claim_id": {"source_step": "create_claim", "output_field": "claim_id"},
                "currency": "CNY",
            },
            meta,
        ),
        ({"claim_id": 42, "currency": "CNY"}, []),
    ):
        monkeypatch.setattr(
            "app.plans.outputs.resolve_plan_inputs",
            lambda session, *, plan, step, _res=bad_result: _res,
        )
        with pytest.raises(TaskError) as exc:
            _resolve_plan_step_envelope(
                None,  # type: ignore[arg-type]
                plan=plan,
                step=ref_step,
            )
        assert exc.value.reason_code == "payload_hash_mismatch"

    # Propagates TaskError from resolve_plan_inputs unchanged.
    def _boom(session: Any, *, plan: Any, step: Any) -> Any:
        raise TaskError("resource_scope_denied", "classification mismatch")

    monkeypatch.setattr("app.plans.outputs.resolve_plan_inputs", _boom)
    with pytest.raises(TaskError) as exc:
        _resolve_plan_step_envelope(
            None,  # type: ignore[arg-type]
            plan=plan,
            step=ref_step,
        )
    assert exc.value.reason_code == "resource_scope_denied"
