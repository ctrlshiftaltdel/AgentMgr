"""Pure behavioral & facade compatibility contracts for ``app.tasks.service`` (Q1 / #172).

Runs without a PostgreSQL connection so refactoring regressions in symbol
exports, public signatures, pure helper invariants, or circular imports are
caught immediately in both local and CI runs.
"""

from __future__ import annotations

import ast
import importlib
import inspect
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.governance.principal import GovernancePrincipal
from app.tasks import service
from app.tasks.errors import NecessityDecision, TaskError

EXPECTED_PUBLIC_EXPORTS: frozenset[str] = frozenset(
    {
        "APPROVAL_MAX_TTL_SECONDS",
        "APPROVAL_TTL_SECONDS",
        "AuthorizationHaltReport",
        "CONFIRMATION_MAX_TTL_SECONDS",
        "CONFIRMATION_TTL_SECONDS",
        "DEFAULT_LEASE_SECONDS",
        "NecessityResult",
        "PARTICIPANT_PRINCIPAL_ATTRIBUTES",
        "TaskEvidenceVerifier",
        "acquire_recovery_lease",
        "add_dependency",
        "assign_task",
        "classify_necessity",
        "complete_task",
        "confirm_stop",
        "confirm_task",
        "consume_confirmation",
        "create_confirmation",
        "deny_task",
        "dependency_blockers",
        "dispatch_deadline_exceeded",
        "escalate_owner_account",
        "escalate_task",
        "evidence_unavailable",
        "fail_task",
        "halt_tasks_for_revoked_token",
        "halt_tasks_for_unbound_channel",
        "mark_running",
        "provide_clarification",
        "reauthorize_task_auth_source",
        "recheck_execution",
        "reconcile_task",
        "record_approval",
        "record_attempt_result",
        "record_dispatch_failure",
        "reissue_confirmation",
        "reject_confirmation",
        "replace_task_after_consumed_confirmation",
        "request_cancel",
        "resolve_owner_escalation",
        "retry_task",
        "revoke_approval",
        "satisfy_confirmation",
        "start_attempt",
        "submit_task",
        "takeover_task",
        "web_channel_binding_for_task",
    }
)

# Symbols outside __all__ that production callers or test suites import from
# ``app.tasks.service`` and must remain available on the compatibility facade.
EXPECTED_COMPAT_EXPORTS: frozenset[str] = frozenset(
    {
        "NecessityDecision",
        "resolve_task_decision_domain",
        "EXECUTION_BOUNDARIES",
        "COMPANY_SCOPE_DENIED_ACTION",
        "SYSTEM_RECOVERY_OPERATIONS",
        "SYSTEM_RECOVERY_EXECUTION_OPERATIONS",
        "_ESCALATABLE_STATES",
        "_EVIDENCE_NEVER_STARTED",
        "_attempt_runtime_elapsed",
        "_base_context",
        "_close_attempt",
        "_confirmation_document",
        "_has_open_attempt",
        "_load_task",
        "_normalize_sla",
        "_perform_transition",
        "_requeue_would_exceed_runtime",
        "_require_confirmation_issuer",
        "_require_task_authority",
        "_resolve_web_binding_channel_domain",
        # Auth-source re-exports consumed via ``app.tasks.service.<name>``
        "auth_source_identity",
        "extract_task_auth_source",
        "lock_auth_source_row",
        "peek_task_auth_source_unlocked",
        "try_lock_auth_source_row",
        "verify_locked_auth_source",
    }
)


def _principal(
    principal_id: str,
    *,
    principal_type: str = "employee",
    company_id: int | None = 1,
    employee_id: int | None = None,
) -> GovernancePrincipal:
    return GovernancePrincipal(
        principal_id=principal_id,
        principal_type=principal_type,
        employee_id=employee_id,
        service_identity_id=None,
        company_id=company_id,
        role_ids=(),
        account_status="active",
        identity_assurance="strong",
    )


def test_facade_public_and_compat_exports_complete() -> None:
    assert set(service.__all__) == EXPECTED_PUBLIC_EXPORTS
    for name in EXPECTED_PUBLIC_EXPORTS | EXPECTED_COMPAT_EXPORTS:
        assert hasattr(service, name), f"app.tasks.service missing expected symbol {name!r}"
    assert service.NecessityDecision is NecessityDecision


def test_facade_constants_unchanged() -> None:
    assert service.PARTICIPANT_PRINCIPAL_ATTRIBUTES == (
        "requester_principal_id",
        "owner_principal_id",
        "assignee_principal_id",
        "executor_principal_id",
        "approver_principal_id",
    )
    assert service.CONFIRMATION_TTL_SECONDS == 900
    assert service.APPROVAL_TTL_SECONDS == 3600
    assert service.CONFIRMATION_MAX_TTL_SECONDS == 86400
    assert service.APPROVAL_MAX_TTL_SECONDS == 86400
    assert service.DEFAULT_LEASE_SECONDS == 300


@pytest.mark.parametrize(
    ("fn_name", "expected_params"),
    [
        # 1. Submit / intake
        (
            "classify_necessity",
            (
                "session",
                "requester",
                "goal",
                "provided_inputs",
                "goal_hash",
                "operation_key",
                "operation_fingerprint",
                "call_role",
                "service_id",
                "natural_business_key",
            ),
        ),
        (
            "submit_task",
            (
                "session",
                "requester",
                "idempotency_key",
                "goal",
                "owner",
                "executor",
                "assignee",
                "approver",
                "summary",
                "priority",
                "priority_authorized_by",
                "priority_rationale",
                "due_at",
                "sla",
                "execution_mode",
                "dispatch_mode",
                "resource_scope",
                "requested_capabilities",
                "policy_set_id",
                "policy_version",
                "payload",
                "confirmation_ref",
                "approval_ref",
                "provided_inputs",
                "max_attempts",
                "retry_budget",
                "retry_safe",
                "max_calls",
                "max_runtime_seconds",
                "max_cost_units",
                "client_task_ref",
                "correlation_id",
                "runtime_capabilities_verified",
                "auth_source",
                "required_auth_scopes",
                "request_record_id",
                "business_operation_id",
                "business_content",
                "call_role",
                "target_object_version",
                "verification_target",
                "verification_round",
                "now",
            ),
        ),
        (
            "provide_clarification",
            (
                "session",
                "task_id",
                "actor",
                "provided_inputs",
                "resource_scope",
                "payload",
                "expected_revision",
                "now",
            ),
        ),
        # 2. Responsibility & dependencies
        (
            "assign_task",
            ("session", "task_id", "actor", "assignee", "executor", "owner", "expected_revision", "now"),
        ),
        (
            "add_dependency",
            ("session", "task_id", "depends_on_task_id", "actor", "type", "now"),
        ),
        ("dependency_blockers", ("session", "task_id")),
        # 3. Approval & confirmation gates
        (
            "create_confirmation",
            ("session", "task_id", "actor", "payload", "purpose", "ttl_seconds", "channel_binding", "now"),
        ),
        (
            "satisfy_confirmation",
            ("session", "task_id", "actor", "confirmation_id", "payload", "channel", "now"),
        ),
        (
            "confirm_task",
            (
                "session",
                "task_id",
                "actor",
                "confirmation_id",
                "payload",
                "channel",
                "expected_revision",
                "expected_payload_hash",
                "now",
            ),
        ),
        (
            "consume_confirmation",
            (
                "session",
                "task_id",
                "actor",
                "confirmation_id",
                "call_id",
                "payload_hash_value",
                "channel",
                "allow_managed_service",
                "now",
            ),
        ),
        (
            "reject_confirmation",
            (
                "session",
                "task_id",
                "actor",
                "confirmation_id",
                "reason",
                "expected_revision",
                "now",
            ),
        ),
        (
            "reissue_confirmation",
            (
                "session",
                "task_id",
                "actor",
                "purpose",
                "ttl_seconds",
                "channel_binding",
                "expected_revision",
                "now",
            ),
        ),
        (
            "record_approval",
            (
                "session",
                "task_id",
                "actor",
                "decision",
                "reason",
                "ttl_seconds",
                "expected_revision",
                "expected_payload_hash",
                "now",
            ),
        ),
        (
            "revoke_approval",
            ("session", "task_id", "actor", "reason_code", "expected_revision", "now"),
        ),
        (
            "deny_task",
            (
                "session",
                "task_id",
                "actor",
                "reason_code",
                "evidence_refs",
                "side_effects_reconciled",
                "expected_revision",
                "now",
            ),
        ),
        ("web_channel_binding_for_task", ("session", "task")),
        # 4. Execution / dispatch / attempt
        (
            "acquire_recovery_lease",
            ("session", "task_id", "actor", "lease_seconds", "now"),
        ),
        (
            "start_attempt",
            (
                "session",
                "task_id",
                "actor",
                "worker_id",
                "fencing_token",
                "runtime_ref",
                "execution_ref",
                "idempotency_key",
                "expected_revision",
                "boundary",
                "now",
            ),
        ),
        (
            "mark_running",
            (
                "session",
                "task_id",
                "actor",
                "worker_id",
                "fencing_token",
                "evidence_ref",
                "expected_revision",
                "boundary",
                "now",
            ),
        ),
        (
            "record_attempt_result",
            (
                "session",
                "task_id",
                "actor",
                "outcome",
                "worker_id",
                "fencing_token",
                "result_ref",
                "evidence_refs",
                "stop_confirmed",
                "error_code",
                "reason",
                "side_effects_reconciled",
                "side_effect_conclusion",
                "side_effect_evidence_refs",
                "evidence_source",
                "call_id",
                "expected_revision",
                "boundary",
                "now",
            ),
        ),
        (
            "record_dispatch_failure",
            (
                "session",
                "task_id",
                "actor",
                "outcome",
                "worker_id",
                "fencing_token",
                "evidence_refs",
                "reason",
                "expected_revision",
                "now",
            ),
        ),
        (
            "dispatch_deadline_exceeded",
            (
                "session",
                "task_id",
                "actor",
                "evidence_refs",
                "no_side_effects_evidence",
                "worker_id",
                "fencing_token",
                "expected_revision",
                "now",
            ),
        ),
        ("request_cancel", ("session", "task_id", "actor", "cancel_id", "expected_revision", "now")),
        (
            "confirm_stop",
            (
                "session",
                "task_id",
                "actor",
                "evidence_refs",
                "stop_confirmed",
                "side_effects_reconciled",
                "worker_id",
                "fencing_token",
                "expected_revision",
                "now",
            ),
        ),
        # 5. Reconcile, recovery & escalation
        (
            "retry_task",
            ("session", "task_id", "actor", "capability", "action_safely_retryable", "expected_revision", "now"),
        ),
        (
            "reconcile_task",
            (
                "session",
                "task_id",
                "actor",
                "outcome",
                "evidence_refs",
                "stop_confirmed",
                "no_side_effect_evidence",
                "side_effect_conclusion",
                "side_effect_evidence_refs",
                "evidence_source",
                "call_id",
                "attempt_number",
                "operation_key",
                "operation_fingerprint",
                "query_window_closed",
                "capability",
                "worker_id",
                "fencing_token",
                "expected_revision",
                "now",
            ),
        ),
        (
            "replace_task_after_consumed_confirmation",
            (
                "session",
                "old_task_id",
                "actor",
                "idempotency_key",
                "expected_revision",
                "now",
            ),
        ),
        (
            "takeover_task",
            (
                "session",
                "task_id",
                "actor",
                "action",
                "result_ref",
                "evidence_refs",
                "side_effects_reconciled",
                "side_effect_conclusion",
                "call_id",
                "capability",
                "expected_revision",
                "now",
            ),
        ),
        (
            "escalate_task",
            (
                "session",
                "task_id",
                "actor",
                "reason_code",
                "evidence_refs",
                "worker_id",
                "fencing_token",
                "expected_revision",
                "now",
            ),
        ),
        (
            "escalate_owner_account",
            ("session", "task_id", "actor", "status", "reason_code", "expected_revision", "now"),
        ),
        (
            "resolve_owner_escalation",
            ("session", "task_id", "actor", "owner", "expected_revision", "now"),
        ),
        # 6. Verification, PEP recheck & auth-source halts
        (
            "complete_task",
            (
                "session",
                "task_id",
                "actor",
                "result_ref",
                "evidence_refs",
                "evidence",
                "allow_partial",
                "owner_accepted_partial",
                "worker_id",
                "fencing_token",
                "expected_revision",
                "now",
            ),
        ),
        (
            "fail_task",
            (
                "session",
                "task_id",
                "actor",
                "reason",
                "evidence_refs",
                "stop_confirmed",
                "error_code",
                "dispatch_outcome",
                "worker_id",
                "fencing_token",
                "expected_revision",
                "now",
            ),
        ),
        (
            "evidence_unavailable",
            (
                "session",
                "task_id",
                "actor",
                "evidence_refs",
                "worker_id",
                "fencing_token",
                "expected_revision",
                "now",
            ),
        ),
        (
            "recheck_execution",
            (
                "session",
                "task_id",
                "actor",
                "capability",
                "call_id",
                "payload_hash_value",
                "resource_scope",
                "tool_contract_version",
                "tool_contract_id",
                "tool_contract_hash",
                "channel",
                "confirmation_id",
                "worker_id",
                "fencing_token",
                "expected_revision",
                "now",
            ),
        ),
        ("halt_tasks_for_revoked_token", ("session", "token_id", "actor", "now")),
        ("halt_tasks_for_unbound_channel", ("session", "channel_binding_id", "actor", "now")),
        ("reauthorize_task_auth_source", ("session", "task_id", "actor", "new_auth_source", "now")),
    ],
)
def test_public_entrypoint_signatures_preserved(
    fn_name: str, expected_params: tuple[str, ...]
) -> None:
    fn = getattr(service, fn_name)
    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    assert tuple(p.name for p in params) == expected_params
    assert params[0].name == "session"
    assert params[0].kind == inspect.Parameter.POSITIONAL_OR_KEYWORD
    if fn_name in {"dependency_blockers", "web_channel_binding_for_task"}:
        assert all(p.kind == inspect.Parameter.POSITIONAL_OR_KEYWORD for p in params[1:])
    else:
        assert all(p.kind == inspect.Parameter.KEYWORD_ONLY for p in params[1:])


def test_pure_request_fingerprint_is_deterministic_and_sensitive() -> None:
    owner = _principal("emp:1", employee_id=1)
    executor = _principal("emp:2", employee_id=2)
    approver = _principal("emp:3", employee_id=3)
    due = datetime(2026, 5, 1, 12, 0, tzinfo=UTC)

    fp1 = service._request_fingerprint(
        goal_hash="gh_1",
        payload_hash_value="ph_1",
        owner=owner,
        executor=executor,
        approver=approver,
        priority="normal",
        due_at=due,
        sla={"response_seconds": 60, "resolution_seconds": 300},
        execution_mode="advisory",
        scope={"company_id": 1, "department_id": 2},
        capabilities=["expense.read@1.0.0"],
    )
    fp2 = service._request_fingerprint(
        goal_hash="gh_1",
        payload_hash_value="ph_1",
        owner=owner,
        executor=executor,
        approver=approver,
        priority="normal",
        due_at=due,
        sla={"resolution_seconds": 300, "response_seconds": 60},
        execution_mode="advisory",
        scope={"department_id": 2, "company_id": 1},
        capabilities=["expense.read@1.0.0"],
    )
    fp_changed = service._request_fingerprint(
        goal_hash="gh_1",
        payload_hash_value="ph_2",
        owner=owner,
        executor=executor,
        approver=approver,
        priority="normal",
        due_at=due,
        sla={"response_seconds": 60, "resolution_seconds": 300},
        execution_mode="advisory",
        scope={"company_id": 1, "department_id": 2},
        capabilities=["expense.read@1.0.0"],
    )
    assert fp1 == fp2
    assert fp1 != fp_changed


def test_pure_validate_evidence_refs_rejects_empty_and_blank() -> None:
    assert service._validate_evidence_refs(["evidence:ok_1", "evidence:ok_2"]) == (
        "evidence:ok_1",
        "evidence:ok_2",
    )
    with pytest.raises(TaskError) as empty_exc:
        service._validate_evidence_refs([])
    assert empty_exc.value.reason_code == "evidence_missing"
    with pytest.raises(TaskError) as blank_exc:
        service._validate_evidence_refs(["   "])
    assert blank_exc.value.reason_code == "evidence_missing"


def test_pure_approver_independence_rejects_participants() -> None:
    requester = _principal("emp:10", principal_type="person", company_id=1, employee_id=10)
    owner = _principal("emp:11", principal_type="person", company_id=1, employee_id=11)
    executor = _principal("emp:12", principal_type="person", company_id=1, employee_id=12)
    independent = _principal("emp:99", principal_type="person", company_id=1, employee_id=99)
    cross_company = _principal("emp:98", principal_type="person", company_id=2, employee_id=98)
    service_actor = _principal("svc:97", principal_type="service", company_id=1)

    task = SimpleNamespace(
        company_id=1,
        requester_principal_id=requester.principal_id,
        owner_principal_id=owner.principal_id,
        executor_principal_id=executor.principal_id,
    )
    assert service._approver_is_independent(independent, task) is True
    assert service._approver_is_independent(requester, task) is False
    assert service._approver_is_independent(owner, task) is False
    assert service._approver_is_independent(executor, task) is False
    assert service._approver_is_independent(cross_company, task) is False
    assert service._approver_is_independent(service_actor, task) is False
    assert service._approver_is_independent(None, task) is False


def test_pure_normalize_sla_validation() -> None:
    assert service._normalize_sla(None) == {}
    normalized = service._normalize_sla(
        {
            "response_by": datetime(2026, 5, 1, 12, 0, tzinfo=UTC),
            "confirmation_channel": "web",
            "decision_auth_source": " hub_token ",
            "escalation_after_minutes": 30,
        }
    )
    assert normalized["response_by"].endswith("Z")
    assert normalized["confirmation_channel"] == "web"
    assert normalized["decision_auth_source"] == "hub_token"
    assert normalized["escalation_after_minutes"] == 30
    with pytest.raises(TaskError):
        service._normalize_sla({"escalation_after_minutes": 0})
    with pytest.raises(TaskError):
        service._normalize_sla({"response_by": "not-a-datetime"})


def test_service_and_sibling_modules_import_cleanly() -> None:
    for mod_name in (
        "app.tasks._service.core",
        "app.tasks._service.context",
        "app.tasks._service.evaluation",
        "app.tasks._service.submission",
        "app.tasks._service.responsibility",
        "app.tasks._service.gates",
        "app.tasks._service.execution_ops",
        "app.tasks._service.recovery",
        "app.tasks._service.escalation",
        "app.tasks._service.verification_ops",
        "app.tasks.service",
        "app.tasks.auth_source",
        "app.tasks.worker",
        "app.tasks.execution",
        "app.tasks.intake",
    ):
        mod = importlib.import_module(mod_name)
        assert mod is not None


def test_internal_service_submodules_form_strict_dag() -> None:
    pkg_dir = Path(__file__).resolve().parents[2] / "tasks" / "_service"
    submodules = {p.stem: p for p in pkg_dir.glob("*.py") if p.stem != "__init__"}
    assert len(submodules) == 10

    def _resolve_from(node: ast.ImportFrom, current_pkg: tuple[str, ...]) -> str:
        if node.level == 0:
            return node.module or ""
        drop = node.level - 1
        base = current_pkg[: len(current_pkg) - drop] if drop else current_pkg
        parts = list(base)
        if node.module:
            parts.extend(node.module.split("."))
        return ".".join(parts)

    graph: dict[str, set[str]] = {name: set() for name in submodules}
    facade_back_imports: list[tuple[str, str]] = []
    current_pkg = ("app", "tasks", "_service")
    for name, path in submodules.items():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    target_mod = alias.name
                    if target_mod == "app.tasks.service" or target_mod.startswith("app.tasks.service."):
                        facade_back_imports.append((name, target_mod))
                    elif target_mod.startswith("app.tasks._service."):
                        target = target_mod.split(".")[3]
                        if target in graph and target != name:
                            graph[name].add(target)
            elif isinstance(node, ast.ImportFrom):
                resolved = _resolve_from(node, current_pkg)
                if resolved == "app.tasks.service" or resolved.startswith("app.tasks.service."):
                    facade_back_imports.append((name, resolved))
                elif resolved == "app.tasks":
                    for alias in node.names:
                        if alias.name == "service":
                            facade_back_imports.append((name, "app.tasks.service"))
                elif resolved == "app.tasks._service":
                    for alias in node.names:
                        if alias.name in graph and alias.name != name:
                            graph[name].add(alias.name)
                elif resolved.startswith("app.tasks._service."):
                    target = resolved.split(".")[3]
                    if target in graph and target != name:
                        graph[name].add(target)

    assert not facade_back_imports, (
        f"Submodules must not import app.tasks.service facade: {facade_back_imports}"
    )

    # Kahn's topological sort fails if any cycle exists
    indegree = {u: 0 for u in graph}
    for deps in graph.values():
        for v in deps:
            indegree[v] += 1
    queue = [u for u, d in indegree.items() if d == 0]
    visited = 0
    while queue:
        u = queue.pop()
        visited += 1
        for v in graph[u]:
            indegree[v] -= 1
            if indegree[v] == 0:
                queue.append(v)
    assert visited == len(graph), f"Cycle detected in app.tasks._service: {graph}"
