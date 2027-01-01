"""Per-tool Nextcloud contract identifiers and narrow-only policy (Issue #230)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.governance.nextcloud_policy import initial_policy_document
from app.governance.nextcloud_tool_ids import (
    per_tool_capability,
    per_tool_spec,
    per_tool_specs,
)
from app.governance.nextcloud_tool_map import TOOL_MAPPINGS
from app.governance.policies import (
    CAPABILITY_PATTERN,
    authorization_pattern_matches,
    parse_policy_document,
)
from app.tasks.connectors import nextcloud as connector

DELETE = per_tool_capability("files_delete", upstream_version="1.4.0")
SEARCH = per_tool_capability("files_search", upstream_version="1.4.0")


def test_duplicate_key_ignores_preview_and_entry_point() -> None:
    def plan(capability: str, plan_state: str, path: str = "/synthetic"):
        return connector.build_write_call_plan(
            capability=capability,
            tool_name="files_delete",
            arguments={"path": path, "confirm": True, "plan_state": plan_state},
            config=connector.B2ConnectorConfig(),
        )

    def key(value) -> str:
        return connector._business_call_key(value.tool_name, value.arguments)

    shared = plan(per_tool_spec(DELETE).base_capability, "state-a")
    narrow = plan(DELETE, "state-b")
    assert key(shared) == key(narrow)
    assert key(shared) != key(plan(DELETE, "state-a", "/synthetic-other"))
    assert shared.client_task_ref != narrow.client_task_ref
    assert shared.payload_hash != narrow.payload_hash


@pytest.mark.parametrize(
    ("state", "result", "expected"),
    [
        ("running", {}, "task_in_flight"),
        ("unknown", {}, "upstream_write_unverified"),
        ("needs_human", {}, "upstream_write_unverified"),
        (
            "timed_out",
            {"side_effect_conclusion": "UNKNOWN"},
            "upstream_write_unverified",
        ),
        (
            "failed",
            {"side_effect_conclusion": "UNKNOWN", "error_code": "upstream_forbidden"},
            None,
        ),
        ("failed", {"side_effect_conclusion": "NONE"}, None),
        # 带错误标记的回复可能发生在写入之后，缺少判定标记时按未知处理。
        (
            "failed",
            {"side_effect_conclusion": "UNKNOWN", "error_code": "upstream_tool_error"},
            "upstream_write_unverified",
        ),
        (
            "failed",
            {
                "side_effect_conclusion": "UNKNOWN",
                "error_code": "upstream_tool_error",
                "write_not_applied": True,
            },
            None,
        ),
        ("unknown", {"write_not_applied": True}, "upstream_write_unverified"),
        ("needs_human", {"write_not_applied": True}, "upstream_write_unverified"),
        ("awaiting_confirmation", {}, None),
        ("succeeded", {}, None),
    ],
)
def test_unsettled_write_states(state, result, expected) -> None:
    task = SimpleNamespace(state=state, attempt=1, result=result)
    assert connector._unsettled_code(task) == expected


def _policy(*extra: dict, hard_denies: list | None = None):
    document = initial_policy_document()
    document["rules"] = [*extra, *document["rules"]]
    document["hard_denies"] = hard_denies or []
    return parse_policy_document(document)


def _rule(capability: str, **fields) -> dict:
    return {"rule_id": "per_tool_extra", "capability": capability, **fields}


def test_every_tool_has_one_fixed_identity() -> None:
    specs = per_tool_specs()
    main = [spec for spec in specs if not spec.is_preview]
    assert len(main) == len(TOOL_MAPPINGS)
    assert len({spec.capability for spec in specs}) == len(specs)
    assert all(CAPABILITY_PATTERN.fullmatch(spec.capability) for spec in specs)


def test_per_tool_rule_inherits_the_shared_ceiling() -> None:
    policy = _policy()
    for spec in per_tool_specs():
        assert policy.rule_for(spec.capability) == policy.rule_for(
            spec.base_capability
        )


@pytest.mark.parametrize(
    "capability",
    ["nextcloud.tool.unknown@1.4.0", "nextcloud.tool.files_delete@9.9.9"],
)
def test_unknown_tool_or_version_matches_nothing(capability: str) -> None:
    assert per_tool_spec(capability) is None
    assert _policy().rule_for(capability) is None
    assert not authorization_pattern_matches("nextcloud.*@*", capability)


def test_per_tool_rule_cannot_widen_the_ceiling() -> None:
    policy = _policy(
        _rule("nextcloud.tool.files_delete@*", max_calls=99, ttl_seconds=86400)
    )
    effective = policy.rule_for(DELETE)
    assert effective.required_confirmation
    assert effective.required_approval
    assert effective.max_calls == 1
    assert effective.ttl_seconds == 3600


def test_per_tool_rule_can_add_gates_without_touching_siblings() -> None:
    policy = _policy(
        _rule("nextcloud.tool.files_search@*", required_confirmation=True)
    )
    assert policy.rule_for(SEARCH).required_confirmation
    listing = per_tool_capability("files_list", upstream_version="1.4.0")
    assert not policy.rule_for(listing).required_confirmation


def test_shared_hard_deny_reaches_each_tool() -> None:
    policy = _policy(hard_denies=[_rule("nextcloud.files.delete@*", effect="deny",
                                        reason_code="policy_denied")])
    assert policy.hard_deny_for(DELETE) is not None


@pytest.mark.parametrize(
    "pattern",
    ["nextcloud.files.read@*", "nextcloud.*@*", "nextcloud.tool.*@*"],
)
def test_wider_authority_does_not_extend_to_a_tool(pattern: str) -> None:
    assert not authorization_pattern_matches(pattern, SEARCH)


def test_one_tool_authority_stays_exact() -> None:
    assert authorization_pattern_matches(SEARCH, SEARCH)
    assert not authorization_pattern_matches(SEARCH, "nextcloud.files.read@1.4.0")
    assert not authorization_pattern_matches(SEARCH, DELETE)


def test_connector_binds_per_tool_id_to_its_tool() -> None:
    policy = _policy()
    with pytest.raises(connector.ConnectorRejected) as caught:
        connector._check_tool_identity(
            policy, policy.rule_for(SEARCH), SEARCH, "files_list"
        )
    assert caught.value.code == "tool_contract_mismatch"


def test_shared_id_cannot_skip_a_per_tool_limit() -> None:
    policy = _policy(
        _rule("nextcloud.tool.files_search@*", required_confirmation=True)
    )
    shared = "nextcloud.files.read@1.4.0"
    rule = policy.rule_for(shared)
    with pytest.raises(connector.ConnectorRejected) as caught:
        connector._check_tool_identity(policy, rule, shared, "files_search")
    assert caught.value.code == "policy_denied"
    connector._check_tool_identity(policy, rule, shared, "files_list")


def test_shared_id_cannot_skip_a_per_tool_hard_deny() -> None:
    policy = _policy(
        hard_denies=[
            _rule(
                "nextcloud.tool.files_search@*",
                effect="deny",
                reason_code="policy_denied",
            )
        ]
    )
    shared = "nextcloud.files.read@1.4.0"
    with pytest.raises(connector.ConnectorRejected):
        connector._check_tool_identity(
            policy, policy.rule_for(shared), shared, "files_search"
        )
