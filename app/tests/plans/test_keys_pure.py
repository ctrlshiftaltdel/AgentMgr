"""Pure unit tests for three-layer deduplication key helpers (Issue #168)."""

from __future__ import annotations

import pytest

from app.plans.errors import PlanError
from app.plans.keys import (
    build_layered_task_goal,
    canonical_operation_fingerprint,
    canonical_request_input_hash,
    derive_operation_key,
)


def _base_goal(summary: str = "Create draft voucher") -> dict:
    return {
        "summary": summary,
        "completion_criteria": [
            {
                "criterion_id": "crit_voucher_1",
                "type": "business_state_equals",
                "verifier": {"verifier_id": "ver_finance", "version": "1.0.0"},
                "resource_ref": "res_voucher_001",
                "evidence_ref": "evidence:voucher_001",
                "expected": "draft_created",
            }
        ],
    }


def test_canonical_request_input_hash_deterministic_and_rejects_secrets() -> None:
    h1 = canonical_request_input_hash({"amount": 100, "currency": "CNY"})
    h2 = canonical_request_input_hash({"currency": "CNY", "amount": 100})
    assert len(h1) == 64
    assert h1 == h2
    assert h1 != canonical_request_input_hash({"amount": 101, "currency": "CNY"})

    for bad_key in ("access_token", "refresh_token", "plaintext_secret", "Authorization", "cookie"):
        with pytest.raises(PlanError) as exc_info:
            canonical_request_input_hash({bad_key: "synthetic"})
        assert exc_info.value.reason_code == "invalid_request"


def test_canonical_operation_fingerprint_excludes_execution_metadata() -> None:
    content_a, fp_a = canonical_operation_fingerprint(
        {
            "account": "acct_1",
            "amount": 2500,
            "currency": "CNY",
            "plan_revision": 1,
            "call_id": "call_1",
            "execution_order": 2,
            "step_id": "draft_step",
            "request_id": "req_1",
        }
    )
    content_b, fp_b = canonical_operation_fingerprint(
        {
            "currency": "CNY",
            "account": "acct_1",
            "amount": 2500,
            "plan_revision": 3,
            "call_id": "call_999",
            "execution_order": 1,
            "step_id": "draft_step_v2",
            "request_id": "req_2",
            "handoff_url": "https://example.invalid/h",
        }
    )
    assert fp_a == fp_b
    assert content_a == content_b == {
        "account": "acct_1",
        "amount": 2500,
        "currency": "CNY",
    }

    _, fp_changed = canonical_operation_fingerprint(
        {"account": "acct_1", "amount": 2600, "currency": "CNY"}
    )
    assert fp_changed != fp_a

    # Nested business objects (including keys named "order") MUST be preserved.
    nested_a, nested_fp_a = canonical_operation_fingerprint(
        {
            "invoice": {"order": {"amount": 500, "currency": "CNY"}},
            "execution_order": 1,
            "plan_revision": 1,
            "call_id": "call_a",
        }
    )
    nested_b, nested_fp_b = canonical_operation_fingerprint(
        {
            "invoice": {"order": {"amount": 500, "currency": "CNY"}},
            "execution_order": 9,
            "plan_revision": 2,
            "call_id": "call_b",
        }
    )
    nested_c, nested_fp_c = canonical_operation_fingerprint(
        {
            "invoice": {"order": {"amount": 600, "currency": "CNY"}},
            "execution_order": 1,
        }
    )
    assert nested_fp_a == nested_fp_b
    assert nested_a == nested_b == {"invoice": {"order": {"amount": 500, "currency": "CNY"}}}
    assert nested_fp_c != nested_fp_a
    assert nested_c["invoice"]["order"]["amount"] == 600

    # Top-level business key "order" is also preserved (never treated as metadata).
    top_a, top_fp_a = canonical_operation_fingerprint({"order": {"amount": 500}})
    top_b, top_fp_b = canonical_operation_fingerprint({"order": {"amount": 600}})
    assert top_fp_a != top_fp_b
    assert top_a["order"]["amount"] == 500
    assert top_b["order"]["amount"] == 600

    with pytest.raises(PlanError) as exc_info:
        canonical_operation_fingerprint({"nested": {"token_hash": "abc"}})
    assert exc_info.value.reason_code == "invalid_business_operation"


def test_derive_operation_key_natural_and_generated() -> None:
    key, nat, origin = derive_operation_key(
        business_domain="finance",
        action="voucher.create_draft",
        natural_id="INV-2026-0001",
    )
    assert key == "finance:voucher.create_draft:INV-2026-0001"
    assert nat == key
    assert origin == "natural"

    explicit, nat2, origin2 = derive_operation_key(
        business_domain="finance",
        action="voucher.create_draft",
        explicit_operation_key="biz_existing_123",
    )
    assert explicit == "biz_existing_123"
    assert nat2 is None
    assert origin2 == "generated"

    # Reusing an existing natural key as explicit_operation_key MUST preserve
    # natural identity instead of downgrading to generated.
    reused, reused_nat, reused_origin = derive_operation_key(
        business_domain="finance",
        action="voucher.create_draft",
        explicit_operation_key="finance:voucher.create_draft:INV-2026-0001",
    )
    assert reused == "finance:voucher.create_draft:INV-2026-0001"
    assert reused_nat == reused
    assert reused_origin == "natural"

    # Mismatched domain/action prefix or conflicting natural_id MUST fail closed.
    for bad_kwargs in (
        {
            "business_domain": "finance",
            "action": "voucher.create_draft",
            "explicit_operation_key": "hr:voucher.create_draft:INV-1",
        },
        {
            "business_domain": "finance",
            "action": "voucher.create_draft",
            "explicit_operation_key": "finance:voucher.create_draft:",
        },
        {
            "business_domain": "finance",
            "action": "voucher.create_draft",
            "natural_id": "INV-1",
            "explicit_operation_key": "finance:voucher.create_draft:INV-2",
        },
    ):
        with pytest.raises(PlanError) as exc_info:
            derive_operation_key(**bad_kwargs)
        assert exc_info.value.reason_code == "invalid_business_operation"

    gen1, nat3, origin3 = derive_operation_key(
        business_domain="finance", action="voucher.create_draft"
    )
    gen2, _, _ = derive_operation_key(
        business_domain="finance", action="voucher.create_draft"
    )
    assert gen1.startswith("biz_")
    assert gen1 != gen2
    assert nat3 is None
    assert origin3 == "generated"

    with pytest.raises(PlanError):
        derive_operation_key(business_domain="BAD DOMAIN", action="act")


def test_build_layered_task_goal_distinguishes_roles_and_readback_rounds() -> None:
    fp = "a" * 64
    preview = build_layered_task_goal(
        base_goal=_base_goal(),
        operation_key="finance:draft:INV-1",
        operation_fingerprint=fp,
        call_role="preview",
        target_object_version="v1",
    )
    write = build_layered_task_goal(
        base_goal=_base_goal(),
        operation_key="finance:draft:INV-1",
        operation_fingerprint=fp,
        call_role="primary_write",
        target_object_version="v1",
    )
    readback_1 = build_layered_task_goal(
        base_goal=_base_goal(),
        operation_key="finance:draft:INV-1",
        operation_fingerprint=fp,
        call_role="verify_readback",
        target_object_version="v1",
        verification_target="voucher_001",
        verification_round=1,
    )
    readback_2 = build_layered_task_goal(
        base_goal=_base_goal(),
        operation_key="finance:draft:INV-1",
        operation_fingerprint=fp,
        call_role="verify_readback",
        target_object_version="v1",
        verification_target="voucher_001",
        verification_round=2,
    )
    assert preview != write
    assert write != readback_1
    assert readback_1 != readback_2
    assert readback_1["operation_binding"]["verification_round"] == 1
    assert readback_2["operation_binding"]["verification_round"] == 2
    assert "verification_round" not in write["operation_binding"]

    with pytest.raises(PlanError):
        build_layered_task_goal(
            base_goal=_base_goal(),
            operation_key="finance:draft:INV-1",
            operation_fingerprint=fp,
            call_role="unknown_role",
        )
    with pytest.raises(PlanError):
        build_layered_task_goal(
            base_goal=_base_goal(),
            operation_key="finance:draft:INV-1",
            operation_fingerprint=fp,
            call_role="verify_readback",
            verification_round=0,
        )
