"""Pure unit tests for the P1B-3 no-managed-downgrade guard and freeze markers."""

from __future__ import annotations

import pytest

import app.runtime as legacy_runtime
from app.governance.errors import GovernanceError
from app.governance import managed_guard
from app.governance.managed_guard import (
    LEGACY_RUNTIME_FREEZE_ADR,
    LEGACY_RUNTIME_TRACK_FROZEN,
    assert_no_managed_downgrade_for_decision,
    catalog_service_proves_managed_equivalence,
    check_no_managed_downgrade,
)
from app.tasks import execution as legacy_execution


def test_check_no_managed_downgrade_fails_closed_when_policy_inactive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(managed_guard, "get_active", lambda *args, **kwargs: None)

    with pytest.raises(GovernanceError) as retired_err:
        check_no_managed_downgrade(
            object(),  # type: ignore[arg-type]
            company_id=1,
            capability="managed.task@1.0.0",
            policy_version="1.0.0",
            decision_id=None,
            service_driver_kind="mcp_streamable_http",
        )
    assert retired_err.value.reason_code == "policy_version_invalid"
    assert (
        retired_err.value.context.get("reason")
        == "managed_guard_policy_not_active"
    )

    with pytest.raises(GovernanceError) as missing_err:
        check_no_managed_downgrade(
            object(),  # type: ignore[arg-type]
            company_id=1,
            capability="managed.task@1.0.0",
            policy_version=None,
            decision_id=None,
            service_driver_kind="mcp_streamable_http",
        )
    assert missing_err.value.reason_code == "policy_unavailable"
    assert (
        missing_err.value.context.get("reason")
        == "managed_guard_policy_not_active"
    )


def test_freeze_markers_are_enabled() -> None:
    assert LEGACY_RUNTIME_TRACK_FROZEN is True
    assert LEGACY_RUNTIME_FREEZE_ADR == "ADR-013"
    assert legacy_runtime.RUNTIME_TRACK_FROZEN is True
    assert legacy_runtime.RUNTIME_FREEZE_ADR == "ADR-013"
    assert legacy_execution.RUNTIME_DISPATCHER_FROZEN is True
    assert legacy_execution.RUNTIME_FREEZE_ADR == "ADR-013"


@pytest.mark.parametrize(
    "driver_kind",
    [
        None,
        "http_template",
        "mcp_streamable_http",
        "internal_in_process",
        "unknown_driver",
    ],
)
def test_catalog_drivers_do_not_prove_managed_equivalence(
    driver_kind: str | None,
) -> None:
    assert catalog_service_proves_managed_equivalence(driver_kind) is False


def test_non_managed_decisions_pass() -> None:
    assert_no_managed_downgrade_for_decision(
        decision_type="allow",
        decision_execution_mode="advisory",
        requested_execution_mode="advisory",
        rule_requires_managed_execution=False,
    )
    assert_no_managed_downgrade_for_decision(
        decision_type="allow",
        decision_execution_mode="governed_resource_access",
        requested_execution_mode="governed_resource_access",
        rule_requires_managed_execution=False,
    )


def test_consistent_managed_decision_passes_guard() -> None:
    assert_no_managed_downgrade_for_decision(
        decision_type="managed_execution_required",
        decision_execution_mode="managed_execution",
        requested_execution_mode="managed_execution",
        rule_requires_managed_execution=True,
    )
    assert_no_managed_downgrade_for_decision(
        decision_type="managed_execution_required",
        decision_execution_mode="managed_execution",
        requested_execution_mode=None,
        rule_requires_managed_execution=False,
    )


@pytest.mark.parametrize(
    ("decision_type", "decision_mode", "requested_mode", "rule_requires"),
    [
        ("managed_execution_required", "managed_execution", "advisory", True),
        (
            "managed_execution_required",
            "managed_execution",
            "governed_resource_access",
            False,
        ),
        ("allow", "advisory", "advisory", True),
        ("allow", "governed_resource_access", "governed_resource_access", True),
        ("allow", "managed_execution", "managed_execution", False),
        ("managed_execution_required", "advisory", "advisory", False),
        (
            "managed_execution_required",
            "governed_resource_access",
            "governed_resource_access",
            False,
        ),
    ],
)
def test_managed_downgrade_or_mismatch_is_refused(
    decision_type: str,
    decision_mode: str,
    requested_mode: str,
    rule_requires: bool,
) -> None:
    with pytest.raises(GovernanceError) as exc_info:
        assert_no_managed_downgrade_for_decision(
            decision_type=decision_type,
            decision_execution_mode=decision_mode,
            requested_execution_mode=requested_mode,
            rule_requires_managed_execution=rule_requires,
        )
    assert exc_info.value.reason_code == "execution_mode_mismatch"
    assert (
        exc_info.value.context.get("reason")
        == "managed_execution_downgrade_forbidden"
    )
