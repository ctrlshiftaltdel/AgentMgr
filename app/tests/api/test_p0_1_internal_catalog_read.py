"""P0-1 governed internal read-only catalog summary (Issue #218).

Covers the first governed internal read-only capability
``core.internal_query@1.0.0`` / ``catalog.read`` end to end through the real
Hub application (``create_hub_app``), never bypassing the catalog:

1. Empty catalog: zero-visibility discovery and fail-closed resolution.
2. Explicit lifecycle publication (register -> verify -> publish) enables
   discovery on both REST ``/api/v1`` and MCP ``/mcp`` surfaces.
3. Real execution with an empty payload through REST submit/execute and MCP
   submit/execute; both official result-read paths (REST
   ``GET /api/v1/tasks/{id}/result`` and MCP ``hub.results.get``) expose the
   two caller-visible counts (``service_count`` / ``capability_count``).
4. Counts converge with the caller-visible directory projection: company
   applicability filters cross-company callers, and per-entry RBAC filters
   capabilities whose declarations require a permission the caller lacks
   (a non-expense seeded permission; ``catalog.read`` itself must not depend
   on any expense-domain permission, and elevated roles never inherit it
   implicitly).
5. Token-scope isolation: discovery requires ``hub.read``; a write-only token
   can neither discover nor resolve the read-only capability.
6. Payload tightening: ``catalog.read`` accepts only an empty object;
   unknown or reserved payload keys are rejected on both surfaces.
7. Suspension: hides discovery, blocks resolution and execution of an
   already-queued task (fail closed with no adapter side effects), while
   historical task records stay queryable for the owner.
8. ``task.status_read`` stays closed: it is never published or resolvable,
   publishing a probe is rejected as unregistered, and the handler itself
   rejects the operation with ``unsupported_operation``.
9. Adapter defence in depth: task ownership, contract binding, authorization
   context and channel binding mismatches fail closed on direct invocation.
10. Token revocation and contract drift after queueing block execution.
11. Counts are bounded by both the submitting and the executing token scopes.

Only new test code lives in this file; a separate verification agent runs the
tests. No real credentials or user data are used anywhere.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
import json
from typing import Any

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.entry_security import load_entry_security_config
from app.api.hub_app import create_hub_app
from app.db.models.organization import Company, Employee
from app.dispatch.assembly import assemble_builtin_adapters
from app.dispatch.catalog import (
    CatalogError,
    detect_capability_drift,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    suspend_service,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.models import DispatchCapability
from app.dispatch.contracts import InProcessAdapterContext, SideEffectDisposition
from app.dispatch.internal_query import (
    CATALOG_READ_CAPABILITY,
    CATALOG_READ_HUB_TOOL_NAME,
    CATALOG_READ_OPERATION,
    CATALOG_READ_SERVICE_KEY,
    CATALOG_READ_TOOL_CONTRACT_ID,
    CATALOG_READ_TOOL_CONTRACT_VERSION,
    INTERNAL_QUERY_ADAPTER_ID,
    INTERNAL_QUERY_ADAPTER_VERSION,
    InternalQueryAdapterError,
    build_catalog_read_capability_declaration,
    build_catalog_read_service_declaration,
    execute_internal_query,
)
from app.dispatch.registry import ConnectorRegistry
from app.governance.policies import DEFAULT_POLICY_SET_ID
from app.identity.authorization import Principal
from app.identity.hub_tokens import IssuedHubToken, issue_token, revoke_token
from app.identity.models import EmployeeChannelBinding, EmployeeRole, Role
from app.identity.permissions import (
    PERMISSIONS,
    ROLE_PERMISSION_NUMBERS,
    permissions_for_role,
)
from app.tasks.models import Task
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.governance.helpers import make_org, publish_policy

HUB_BASE = "https://hub.example.test"
HUB_ORIGIN = "https://hub.example.test"

MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}

MIRROR_CONTRACT = "core.catalog_read_mirror"
MIRROR_HUB_TOOL_NAME = "core.catalog.mirror"
STATUS_READ_CONTRACT = "core.task_status_read"
STATUS_READ_HUB_TOOL_NAME = "core.task.status.read"
CONNECTOR_ID = "conn_core_internal_query"


def _pick_rbac_gate() -> tuple[str, str]:
    """Pick a deterministic non-expense seeded permission for per-entry RBAC.

    The chosen triple must not be held by the plain ``employee`` role or by
    ``sysadmin``, so neither the unprivileged caller nor an elevated admin
    implicitly sees the RBAC-gated mirror capability. This keeps the test
    independent of the expense domain.
    """

    excluded = {spec.key for spec in permissions_for_role("employee")} | {
        spec.key for spec in permissions_for_role("sysadmin")
    }
    for spec in PERMISSIONS:
        if spec.resource == "expense_claim" or spec.key in excluded:
            continue
        for role_name, numbers in ROLE_PERMISSION_NUMBERS.items():
            if spec.number in numbers:
                return f"{spec.resource}/{spec.action}/{spec.scope}", role_name
    raise AssertionError("no non-expense seeded permission for RBAC gate")


RBAC_PERMISSION, RBAC_ROLE_NAME = _pick_rbac_gate()


def _policy_rules() -> list[dict[str, Any]]:
    """Allow-list rules for every capability published by this module."""

    rules: list[dict[str, Any]] = []
    for capability in (
        CATALOG_READ_CAPABILITY,
        f"{MIRROR_CONTRACT}@1.0.0",
        f"{STATUS_READ_CONTRACT}@1.0.0",
    ):
        rules.append(
            {
                "rule_id": "p01_"
                + capability.replace(".", "_").replace("@", "_"),
                "capability": capability,
                "allowed_execution_modes": ["governed_resource_access"],
                "allowed_scope_types": ["connector"],
                "allowed_connector_ids": [CONNECTOR_ID],
                "allowed_data_classifications": ["internal"],
                "required_confirmation": False,
                "required_approval": False,
                "max_calls": 1,
                "max_runtime_seconds": 300,
                "ttl_seconds": 3600,
            }
        )
    return rules


def _publish_service(session: Session, *, org: Any) -> Any:
    """Register -> verify -> publish the internal query service once."""

    svc = register_service(
        session,
        build_catalog_read_service_declaration(),
        actor_id=org.admin.id,
    )
    svc = verify_service(session, svc.id, actor_id=org.admin.id)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=svc.contract_hash,
    )
    return svc


def _publish_capability(
    session: Session,
    *,
    org: Any,
    svc: Any,
    contract_id: str = CATALOG_READ_TOOL_CONTRACT_ID,
    declaration_overrides: dict[str, Any] | None = None,
) -> Any:
    """Register -> verify -> publish one capability on an existing service."""

    declaration = build_catalog_read_capability_declaration()
    if declaration_overrides:
        declaration.update(declaration_overrides)
    hub_name = (declaration.get("tool_mapping") or {}).get(
        "hub_tool_name", CATALOG_READ_HUB_TOOL_NAME
    )
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=contract_id,
        tool_contract_version="1.0.0",
        declaration=declaration,
        actor_id=org.admin.id,
    )
    cap = verify_capability(session, cap.id, actor_id=org.admin.id)
    cap = publish_capability(
        session,
        cap.id,
        approver_employee_id=org.admin.id,
        company_ids=[org.company.id],
        expected_contract_hash=cap.tool_contract_hash,
    )
    assert cap.hub_tool_name in (None, hub_name)
    return cap


def _role(session: Session, name: str) -> Role:
    row = session.scalar(select(Role).where(Role.name == name))
    assert row is not None, f"seeded role {name!r} missing"
    return row


def _seed_world(
    session: Session,
    *,
    with_mirror: bool = False,
) -> dict[str, Any]:
    """Build a deterministic world with explicit catalog lifecycle only."""

    org = make_org(session)
    publish_policy(
        session,
        org,
        policy_set_id=DEFAULT_POLICY_SET_ID,
        rules=_policy_rules(),
    )
    svc = _publish_service(session, org=org)
    _publish_capability(session, org=org, svc=svc)

    rbac_viewer: Employee | None = None
    if with_mirror:
        rbac_viewer = Employee(
            company_id=org.company.id,
            employee_no=f"P01-RBAC-{org.company.id}",
            status="active",
        )
        session.add(rbac_viewer)
        session.flush()
        session.add(
            EmployeeRole(
                employee_id=rbac_viewer.id,
                role_id=_role(session, RBAC_ROLE_NAME).id,
            )
        )
        _publish_capability(
            session,
            org=org,
            svc=svc,
            contract_id=MIRROR_CONTRACT,
            declaration_overrides={
                "required_permissions": [RBAC_PERMISSION],
                "tool_mapping": {"hub_tool_name": MIRROR_HUB_TOOL_NAME},
            },
        )

    # Second company for applicability/isolation negatives.
    co_b = Company(name=f"P01 Outsider Co {org.company.id}")
    session.add(co_b)
    session.flush()
    outsider_b = Employee(
        company_id=co_b.id,
        employee_no=f"P01-OUT-{co_b.id}",
        status="active",
    )
    admin_b = Employee(
        company_id=co_b.id,
        employee_no=f"P01-ADM-{co_b.id}",
        status="active",
    )
    session.add_all([outsider_b, admin_b])
    session.flush()
    session.add_all(
        [
            EmployeeRole(
                employee_id=outsider_b.id, role_id=_role(session, "employee").id
            ),
            EmployeeRole(
                employee_id=admin_b.id, role_id=_role(session, "sysadmin").id
            ),
        ]
    )

    def _token(employee: Employee, company_id: int, scopes: tuple[str, ...]) -> Any:
        issuing_admin = org.admin.id if company_id == org.company.id else admin_b.id
        return issue_token(
            session,
            principal=Principal(employee_id=issuing_admin, company_id=company_id),
            employee_id=employee.id,
            scopes=scopes,
            ttl=3600,
        )

    tokens: dict[str, Any] = {
        "employee": _token(
            org.employee, org.company.id, ("hub.read", "hub.write")
        ),
        "read_only": _token(org.employee, org.company.id, ("hub.read",)),
        "write_only": _token(org.employee, org.company.id, ("hub.write",)),
        "admin": _token(org.admin, org.company.id, ("hub.read", "hub.write")),
        "outsider": _token(outsider_b, co_b.id, ("hub.read", "hub.write")),
    }
    if rbac_viewer is not None:
        tokens["rbac_viewer"] = _token(
            rbac_viewer, org.company.id, ("hub.read", "hub.write")
        )
    session.commit()
    return {
        "org": org,
        "co_b": co_b,
        "outsider_b": outsider_b,
        "service": svc,
        **tokens,
    }


@pytest.fixture(scope="module")
def _schema(test_db_url: str) -> None:
    from alembic import command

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


@pytest.fixture()
def client(engine: Engine) -> Iterator[TestClient]:
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    sec_cfg = load_entry_security_config(
        "hub",
        env={
            "AJAIMGR_HUB_ALLOWED_HOSTS": "hub.example.test",
            "AJAIMGR_HUB_ALLOWED_ORIGINS": HUB_ORIGIN,
        },
    )
    hub_app = create_hub_app(session_factory=factory, security_config=sec_cfg)
    with TestClient(hub_app, base_url=HUB_BASE) as test_client:
        yield test_client


def _plaintext(token: IssuedHubToken | str) -> str:
    """Normalize an issued-token object to its one-time plaintext (never logged)."""

    if isinstance(token, IssuedHubToken):
        return token.plaintext_token
    return token


def _auth(token: IssuedHubToken | str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_plaintext(token)}"}


def _rest_services(client: TestClient, token: str) -> list[dict[str, Any]]:
    res = client.get("/api/v1/services", headers=_auth(token))
    assert res.status_code == 200, res.text
    return res.json()["services"]


def _rest_capabilities(client: TestClient, token: str) -> list[dict[str, Any]]:
    res = client.get("/api/v1/capabilities", headers=_auth(token))
    assert res.status_code == 200, res.text
    return res.json()["capabilities"]


def _rest_submit(
    client: TestClient,
    token: str,
    *,
    idempotency_key: str,
    payload: dict[str, Any] | None = None,
    hub_tool_name: str | None = CATALOG_READ_HUB_TOOL_NAME,
    tool_contract_id: str | None = None,
    tool_contract_version: str | None = None,
) -> Any:
    body: dict[str, Any] = {
        "idempotency_key": idempotency_key,
        "payload": {} if payload is None else payload,
    }
    if hub_tool_name is not None:
        body["hub_tool_name"] = hub_tool_name
    if tool_contract_id is not None:
        body["tool_contract_id"] = tool_contract_id
    if tool_contract_version is not None:
        body["tool_contract_version"] = tool_contract_version
    return client.post("/api/v1/requests", json=body, headers=_auth(token))


def _rest_execute(client: TestClient, token: str, task_id: str) -> Any:
    return client.post(f"/api/v1/tasks/{task_id}/execute", headers=_auth(token))


def _rest_result(client: TestClient, token: str, task_id: str) -> dict[str, Any]:
    res = client.get(f"/api/v1/tasks/{task_id}/result", headers=_auth(token))
    assert res.status_code == 200, res.text
    return res.json()


def _mcp_call(
    client: TestClient,
    *,
    token: str,
    tool_name: str,
    arguments: dict[str, Any],
    rpc_id: int = 10,
) -> dict[str, Any]:
    """Return the full JSON-RPC body for a ``tools/call`` request."""

    res = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        headers={**MCP_HEADERS, "Authorization": f"Bearer {_plaintext(token)}"},
    )
    assert res.status_code == 200, res.text
    return res.json()


def _mcp_ok(
    client: TestClient,
    *,
    token: str,
    tool_name: str,
    arguments: dict[str, Any],
    rpc_id: int = 10,
) -> dict[str, Any]:
    body = _mcp_call(
        client, token=token, tool_name=tool_name, arguments=arguments, rpc_id=rpc_id
    )
    assert "result" in body, body
    assert not body["result"].get("isError", False), body
    return json.loads(body["result"]["content"][0]["text"])


def _mcp_error_message(
    client: TestClient,
    *,
    token: IssuedHubToken | str,
    tool_name: str,
    arguments: dict[str, Any],
) -> str:
    body = _mcp_call(client, token=token, tool_name=tool_name, arguments=arguments)
    result = body.get("result")
    assert isinstance(result, dict), body
    assert result.get("isError") is True, body
    content = result.get("content")
    assert isinstance(content, list) and content, body
    text = content[0].get("text")
    assert isinstance(text, str) and text, body
    return text


def _mcp_services(client: TestClient, token: str) -> list[dict[str, Any]]:
    return _mcp_ok(client, token=token, tool_name="hub.services.list", arguments={})[
        "services"
    ]


def _mcp_capabilities(
    client: TestClient,
    token: str,
    *,
    query: str | None = None,
) -> list[dict[str, Any]]:
    arguments: dict[str, Any] = {}
    if query is not None:
        arguments["query"] = query
    return _mcp_ok(
        client,
        token=token,
        tool_name="hub.capabilities.search",
        arguments=arguments,
    )["capabilities"]


def _assert_no_plaintext_token_leak(
    payload: dict[str, Any], plaintext_token: IssuedHubToken | str
) -> None:
    serialized = json.dumps(payload, ensure_ascii=False)
    assert _plaintext(plaintext_token) not in serialized


def test_adapter_contract_declares_only_executable_catalog_read() -> None:
    """The adapter assembly and declaration must fail closed by construction."""

    registry = ConnectorRegistry()
    assemble_builtin_adapters(registry)
    assert registry.has_operation(
        INTERNAL_QUERY_ADAPTER_ID, INTERNAL_QUERY_ADAPTER_VERSION, "catalog.read"
    )

    declaration = build_catalog_read_capability_declaration()
    serialized = json.dumps(declaration, ensure_ascii=False)
    # The catalog permission must never depend on the expense domain.
    assert "expense_claim" not in serialized
    for permission in declaration["required_permissions"]:
        resource, action, scope = permission.split("/")
        assert any(spec.key == (resource, action, scope) for spec in PERMISSIONS)
    assert declaration["internal_operation"] == "catalog.read"
    assert declaration["risk"]["side_effects"] == ["read_only"]
    assert declaration["confirmation_policy"] == "none"
    assert declaration["tool_mapping"]["hub_tool_name"] == CATALOG_READ_HUB_TOOL_NAME
    # Empty-arguments contract.
    assert declaration["input_schema"]["additionalProperties"] is False
    assert declaration["input_schema"]["required"] == []
    assert declaration["input_schema"]["properties"] == {}
    # Two-count output contract.
    assert declaration["output_schema"]["required"] == [
        "service_count",
        "capability_count",
    ]
    service_declaration = build_catalog_read_service_declaration()
    assert service_declaration["service_key"] == CATALOG_READ_SERVICE_KEY
    assert service_declaration["internal_adapter_id"] == INTERNAL_QUERY_ADAPTER_ID
    assert (
        service_declaration["internal_adapter_version"]
        == INTERNAL_QUERY_ADAPTER_VERSION
    )


def test_empty_catalog_hides_discovery_and_blocks_resolution(
    engine: Engine, session: Session, client: TestClient
) -> None:
    org = make_org(session)
    token = issue_token(
        session,
        principal=Principal(employee_id=org.admin.id, company_id=org.company.id),
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    session.commit()

    assert _rest_services(client, token) == []
    assert _rest_capabilities(client, token) == []
    assert _mcp_services(client, token) == []
    assert _mcp_capabilities(client, token) == []

    res = _rest_submit(client, token, idempotency_key="p01-empty-rest")
    assert res.status_code == 404, res.text
    assert res.json()["error"]["code"] == "not_found"

    message = _mcp_error_message(
        client,
        token=token,
        tool_name="hub.requests.submit",
        arguments={
            "idempotency_key": "p01-empty-mcp",
            "payload": {},
            "hub_tool_name": CATALOG_READ_HUB_TOOL_NAME,
        },
    )
    assert "not_found" in message


def test_publication_enables_rest_and_mcp_discovery(
    engine: Engine, session: Session, client: TestClient
) -> None:
    world = _seed_world(session)
    token = world["employee"]

    services = _rest_services(client, token)
    assert [s["service_key"] for s in services] == [CATALOG_READ_SERVICE_KEY]
    caps = _rest_capabilities(client, token)
    assert [c["hub_tool_name"] for c in caps] == [CATALOG_READ_HUB_TOOL_NAME]
    assert caps[0]["tool_contract_id"] == CATALOG_READ_TOOL_CONTRACT_ID
    assert caps[0]["tool_contract_version"] == CATALOG_READ_TOOL_CONTRACT_VERSION

    assert [s["service_key"] for s in _mcp_services(client, token)] == [
        CATALOG_READ_SERVICE_KEY
    ]
    mcp_caps = _mcp_capabilities(client, token, query="catalog")
    assert [c["hub_tool_name"] for c in mcp_caps] == [CATALOG_READ_HUB_TOOL_NAME]

    # Discovery is read-only: a hub.read-only token must also see it.
    assert _rest_capabilities(client, world["read_only"]) == caps


def test_rest_execute_counts_and_official_result_path(
    engine: Engine, session: Session, client: TestClient
) -> None:
    world = _seed_world(session)
    token = world["employee"]

    sub = _rest_submit(client, token, idempotency_key="p01-rest-loop")
    assert sub.status_code == 200, sub.text
    sub_data = sub.json()
    assert sub_data["replayed"] is False
    # Read-only + no confirmation: direct to queued.
    assert sub_data["state"] == "queued"
    assert sub_data["hub_tool_name"] == CATALOG_READ_HUB_TOOL_NAME
    assert sub_data["capability"] == CATALOG_READ_CAPABILITY
    assert sub_data["service_key"] == CATALOG_READ_SERVICE_KEY

    exec_res = _rest_execute(client, token, sub_data["task_id"])
    assert exec_res.status_code == 200, exec_res.text
    exec_data = exec_res.json()
    assert exec_data["state"] == "succeeded"
    counts = {"service_count": 1, "capability_count": 1}
    assert exec_data["result"]["adapter_output"] == counts
    assert exec_data["result"]["outcome_category"] == "REPORTED_SUCCESS"
    assert exec_data["result"]["side_effect_disposition"] == "NONE"
    assert exec_data["attempts"][0]["state"] == "succeeded"

    # Official result-read path must expose the same two counts.
    result = _rest_result(client, token, sub_data["task_id"])
    assert result["state"] == "succeeded"
    assert result["result"]["adapter_output"] == counts
    assert len(result["audit_events"]) >= 4
    _assert_no_plaintext_token_leak(result, world["employee"].plaintext_token)

    # Counts converge with the caller-visible directory projection.
    assert counts == {
        "service_count": len(_rest_services(client, token)),
        "capability_count": len(_rest_capabilities(client, token)),
    }


def test_mcp_execute_counts_and_results_get_path(
    engine: Engine, session: Session, client: TestClient
) -> None:
    world = _seed_world(session)
    token = world["employee"]
    counts = {"service_count": 1, "capability_count": 1}

    sub = _mcp_ok(
        client,
        token=token,
        tool_name="hub.requests.submit",
        arguments={
            "idempotency_key": "p01-mcp-loop",
            "payload": {},
            "hub_tool_name": CATALOG_READ_HUB_TOOL_NAME,
        },
    )
    assert sub["state"] == "queued"
    task_id = sub["task_id"]

    executed = _mcp_ok(
        client,
        token=token,
        tool_name="hub.tasks.execute",
        arguments={"task_id": task_id},
    )
    assert executed["state"] == "succeeded"
    assert executed["result"]["adapter_output"] == counts

    fetched = _mcp_ok(
        client,
        token=token,
        tool_name="hub.results.get",
        arguments={"task_id": task_id},
    )
    assert fetched["state"] == "succeeded"
    assert fetched["result"]["adapter_output"] == counts
    _assert_no_plaintext_token_leak(fetched, token)

    assert counts == {
        "service_count": len(_mcp_services(client, token)),
        "capability_count": len(_mcp_capabilities(client, token)),
    }


def test_counts_follow_company_and_rbac_visibility(
    engine: Engine, session: Session, client: TestClient
) -> None:
    world = _seed_world(session, with_mirror=True)

    admin_caps = _rest_capabilities(client, world["admin"])
    viewer_caps = _rest_capabilities(client, world["rbac_viewer"])
    employee_caps = _rest_capabilities(client, world["employee"])

    # Per-entry RBAC: only the explicit permission holder sees the mirror.
    # Elevated sysadmin never inherits it implicitly.
    assert {c["hub_tool_name"] for c in viewer_caps} == {
        CATALOG_READ_HUB_TOOL_NAME,
        MIRROR_HUB_TOOL_NAME,
    }
    assert {c["hub_tool_name"] for c in admin_caps} == {CATALOG_READ_HUB_TOOL_NAME}
    assert {c["hub_tool_name"] for c in employee_caps} == {CATALOG_READ_HUB_TOOL_NAME}

    viewer_expected = {
        "service_count": len(_rest_services(client, world["rbac_viewer"])),
        "capability_count": len(viewer_caps),
    }

    # The permission holder sees both capabilities in the returned counts.
    sub = _rest_submit(
        client, world["rbac_viewer"], idempotency_key="p01-rbac-viewer"
    )
    assert sub.status_code == 200, sub.text
    viewer_task_id = sub.json()["task_id"]
    exec_res = _rest_execute(client, world["rbac_viewer"], viewer_task_id)
    assert exec_res.status_code == 200, exec_res.text
    viewer_result = _rest_result(client, world["rbac_viewer"], viewer_task_id)
    assert viewer_result["result"]["adapter_output"] == viewer_expected
    assert viewer_result["result"]["adapter_output"]["capability_count"] == 2

    # The plain caller sees only the ungated capability in the counts.
    sub = _rest_submit(
        client, world["employee"], idempotency_key="p01-rbac-employee"
    )
    assert sub.status_code == 200, sub.text
    employee_task_id = sub.json()["task_id"]
    exec_res = _rest_execute(client, world["employee"], employee_task_id)
    assert exec_res.status_code == 200, exec_res.text
    employee_result = _rest_result(client, world["employee"], employee_task_id)
    assert employee_result["result"]["adapter_output"] == {
        "service_count": 1,
        "capability_count": 1,
    }

    # An unprivileged same-company caller cannot resolve the gated capability.
    res = _rest_submit(
        client,
        world["employee"],
        idempotency_key="p01-rbac-denied",
        hub_tool_name=MIRROR_HUB_TOOL_NAME,
    )
    assert res.status_code == 403, res.text
    assert res.json()["error"]["code"] == "forbidden"
    assert res.json()["error"]["message"] == "insufficient permissions"

    # Cross-company callers see nothing and cannot resolve anything.
    assert _rest_services(client, world["outsider"]) == []
    assert _rest_capabilities(client, world["outsider"]) == []
    res = _rest_submit(client, world["outsider"], idempotency_key="p01-outsider")
    assert res.status_code == 404, res.text
    assert res.json()["error"]["code"] == "not_found"
    mcp_message = _mcp_error_message(
        client,
        token=world["outsider"],
        tool_name="hub.requests.submit",
        arguments={
            "idempotency_key": "p01-outsider-mcp",
            "payload": {},
            "hub_tool_name": CATALOG_READ_HUB_TOOL_NAME,
        },
    )
    assert "not_found" in mcp_message


def test_payload_accepts_only_empty_object(
    engine: Engine, session: Session, client: TestClient
) -> None:
    world = _seed_world(session)
    token = world["employee"]

    for payload in ({"probe": 1}, {"claim_id": "x"}, {"name": "control"}):
        res = _rest_submit(
            client,
            token,
            idempotency_key=f"p01-bad-{sorted(payload)[0]}",
            payload=payload,
        )
        assert res.status_code == 400, res.text
        assert res.json()["error"]["code"] == "invalid_request"
        message = _mcp_error_message(
            client,
            token=token,
            tool_name="hub.requests.submit",
            arguments={
                "idempotency_key": f"p01-bad-mcp-{sorted(payload)[0]}",
                "payload": payload,
                "hub_tool_name": CATALOG_READ_HUB_TOOL_NAME,
            },
        )
        assert "invalid_request" in message


def test_scope_and_auth_fail_closed(
    engine: Engine, session: Session, client: TestClient
) -> None:
    world = _seed_world(session)

    anon = client.get("/api/v1/services")
    assert anon.status_code == 401

    # hub.read is required for discovery on both surfaces.
    res = client.get("/api/v1/services", headers=_auth(world["write_only"]))
    assert res.status_code == 403, res.text
    message = _mcp_error_message(
        client,
        token=world["write_only"],
        tool_name="hub.services.list",
        arguments={},
    )
    assert "forbidden" in message

    # A write-only token cannot resolve the read-only capability either.
    res = _rest_submit(
        client, world["write_only"], idempotency_key="p01-scope-denied"
    )
    assert res.status_code == 403, res.text
    assert res.json()["error"]["code"] == "forbidden"


def test_suspension_blocks_discovery_and_queued_execution(
    engine: Engine, session: Session, client: TestClient
) -> None:
    world = _seed_world(session)
    org = world["org"]
    token = world["employee"]

    sub = _rest_submit(client, token, idempotency_key="p01-suspend")
    assert sub.status_code == 200, sub.text
    task_id = sub.json()["task_id"]

    suspend_service(session, world["service"].id, actor_id=org.admin.id)
    session.commit()

    assert _rest_services(client, token) == []
    assert _rest_capabilities(client, token) == []
    assert _mcp_services(client, token) == []
    assert _mcp_capabilities(client, token) == []

    exec_res = _rest_execute(client, token, task_id)
    assert exec_res.status_code == 404, exec_res.text
    assert exec_res.json()["error"]["code"] == "not_found"

    res = _rest_submit(client, token, idempotency_key="p01-suspend-resubmit")
    assert res.status_code == 404, res.text
    assert res.json()["error"]["code"] == "not_found"

    # Historical record stays queryable for reconciliation; no execution ran.
    detail = client.get(f"/api/v1/tasks/{task_id}", headers=_auth(token))
    assert detail.status_code == 200, detail.text
    assert detail.json()["state"] == "queued"
    result = _rest_result(client, token, task_id)
    assert result["attempts"] == []


def test_task_status_read_stays_closed(
    engine: Engine, session: Session, client: TestClient
) -> None:
    world = _seed_world(session)
    token = world["employee"]

    # Never published, therefore invisible and unresolvable on both surfaces.
    assert {c["hub_tool_name"] for c in _rest_capabilities(client, token)} == {
        CATALOG_READ_HUB_TOOL_NAME
    }
    assert {c["hub_tool_name"] for c in _mcp_capabilities(client, token)} == {
        CATALOG_READ_HUB_TOOL_NAME
    }
    res = _rest_submit(
        client,
        token,
        idempotency_key="p01-status-read-never",
        hub_tool_name=None,
        tool_contract_id=STATUS_READ_CONTRACT,
        tool_contract_version="1.0.0",
    )
    assert res.status_code == 404, res.text
    assert res.json()["error"]["code"] == "not_found"

    # Publishing a probe must be rejected: the operation is not registered.
    with pytest.raises(CatalogError) as rejected:
        _publish_capability(
            session,
            org=world["org"],
            svc=world["service"],
            contract_id=STATUS_READ_CONTRACT,
            declaration_overrides={
                "internal_operation": "task.status_read",
                "tool_mapping": {"hub_tool_name": STATUS_READ_HUB_TOOL_NAME},
            },
        )
    assert rejected.value.code == "internal_adapter_unregistered"
    session.rollback()

    res = _rest_submit(
        client,
        token,
        idempotency_key="p01-status-read-probe",
        hub_tool_name=STATUS_READ_HUB_TOOL_NAME,
    )
    assert res.status_code == 404, res.text
    assert res.json()["error"]["code"] == "not_found"


def test_narrow_executor_token_bounds_counts(
    session: Session, client: TestClient
) -> None:
    world = _seed_world(session)
    # A second capability on the same service that needs hub.write to discover.
    _publish_capability(
        session,
        org=world["org"],
        svc=world["service"],
        contract_id=MIRROR_CONTRACT,
        declaration_overrides={
            "risk": {"level": "low", "side_effects": ["internal_write"]},
            "tool_mapping": {"hub_tool_name": MIRROR_HUB_TOOL_NAME},
        },
    )
    session.commit()
    assert len(_rest_capabilities(client, world["employee"])) == 2
    narrow_expected = {
        "service_count": len(_rest_services(client, world["read_only"])),
        "capability_count": len(_rest_capabilities(client, world["read_only"])),
    }
    assert narrow_expected == {"service_count": 1, "capability_count": 1}

    sub = _rest_submit(client, world["employee"], idempotency_key="p01-narrow")
    assert sub.status_code == 200, sub.text
    task_id = sub.json()["task_id"]
    res = _rest_execute(client, world["read_only"], task_id)
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "succeeded"
    assert res.json()["result"]["adapter_output"] == narrow_expected


def _queued_context(
    session: Session, client: TestClient
) -> tuple[dict[str, Any], Task, InProcessAdapterContext]:
    """Queue a real catalog.read task and build its matching adapter context."""

    world = _seed_world(session)
    sub = _rest_submit(client, world["employee"], idempotency_key="p01-adapter")
    assert sub.status_code == 200, sub.text
    assert sub.json()["state"] == "queued"
    task = session.scalar(select(Task).where(Task.task_id == sub.json()["task_id"]))
    assert task is not None
    context = InProcessAdapterContext(
        company_id=task.company_id,
        employee_id=task.requester_employee_id,
        principal_id=task.requester_principal_id,
        task_id=task.task_id,
        operation=CATALOG_READ_OPERATION,
        payload={},
        call_id="call_p01_adapter",
        caller_scopes=frozenset({"hub.read", "hub.write"}),
    )
    return world, task, context


def _assert_adapter_rejects(
    session: Session, context: InProcessAdapterContext, code: str
) -> None:
    with pytest.raises(InternalQueryAdapterError) as rejected:
        execute_internal_query(session, context)
    assert rejected.value.code == code
    assert rejected.value.side_effect_disposition == SideEffectDisposition.NONE


def test_adapter_rejects_status_read_operation(
    session: Session, client: TestClient
) -> None:
    _world, _task, context = _queued_context(session, client)

    _assert_adapter_rejects(
        session,
        replace(context, operation="task.status_read"),
        "unsupported_operation",
    )


def test_adapter_rejects_foreign_task_ownership(
    session: Session, client: TestClient
) -> None:
    world, _task, context = _queued_context(session, client)
    assert execute_internal_query(session, context).output == {
        "service_count": 1,
        "capability_count": 1,
    }

    for foreign in (
        replace(context, task_id="task_p01_missing"),
        replace(context, company_id=world["co_b"].id),
        replace(context, employee_id=world["org"].admin.id),
        replace(context, principal_id="principal_p01_other"),
    ):
        _assert_adapter_rejects(session, foreign, "context_missing")


@pytest.mark.parametrize(
    ("caller_scopes", "code"),
    [
        (None, "context_missing"),
        (frozenset(), "forbidden"),
        (frozenset({"hub.write"}), "forbidden"),
    ],
)
def test_adapter_rejects_missing_or_insufficient_caller_scopes(
    session: Session,
    client: TestClient,
    caller_scopes: frozenset[str] | None,
    code: str,
) -> None:
    _world, _task, context = _queued_context(session, client)

    _assert_adapter_rejects(
        session, replace(context, caller_scopes=caller_scopes), code
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("service_key", "p01_other_service"),
        ("tool_contract_id", MIRROR_CONTRACT),
        ("tool_contract_version", "2.0.0"),
        ("requested_capabilities", []),
        ("requested_capabilities", [f"{MIRROR_CONTRACT}@1.0.0"]),
        (
            "requested_capabilities",
            [CATALOG_READ_CAPABILITY, f"{MIRROR_CONTRACT}@1.0.0"],
        ),
    ],
)
def test_adapter_rejects_contract_binding_mismatch(
    session: Session, client: TestClient, field: str, value: Any
) -> None:
    _world, task, context = _queued_context(session, client)

    if field == "requested_capabilities":
        task.requested_capabilities = value
    else:
        binding = {**task.tool_contract_binding, field: value}
        task.result = {**task.result, "tool_contract": binding}
    session.flush()

    _assert_adapter_rejects(session, context, "forbidden")


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        (None, "context_missing"),
        ({"company_id": -1}, "forbidden"),
        ({"employee_id": -1}, "forbidden"),
        ({"source_kind": "other"}, "forbidden"),
        ({"token_id": 0}, "forbidden"),
        ({"audience": "other"}, "forbidden"),
        ({"scopes": "hub.read"}, "forbidden"),
        ({"scopes": [""]}, "forbidden"),
        ({"scopes": []}, "forbidden"),
        ({"expires_at": "invalid"}, "context_missing"),
        ({"expires_at": "2000-01-01T00:00:00+00:00"}, "forbidden"),
    ],
)
def test_adapter_rejects_invalid_authorization_context(
    session: Session,
    client: TestClient,
    overrides: dict[str, Any] | None,
    code: str,
) -> None:
    _world, task, context = _queued_context(session, client)

    result = dict(task.result)
    if overrides is None:
        del result["hub_authorization"]
    else:
        result["hub_authorization"] = {**result["hub_authorization"], **overrides}
    task.result = result
    session.flush()

    _assert_adapter_rejects(session, context, code)


def test_adapter_rejects_non_hub_decision_source(
    session: Session, client: TestClient
) -> None:
    _world, task, context = _queued_context(session, client)
    task.sla = {**task.sla, "decision_auth_source": "other"}
    session.flush()

    _assert_adapter_rejects(session, context, "context_missing")


@pytest.mark.parametrize(
    ("source_overrides", "row_overrides"),
    [
        ({"channel_binding_id": 0}, {}),
        ({"channel_binding_id": -1}, {}),
        ({"channel_binding_id": 2**62}, {}),
        ({"channel_type": ""}, {}),
        ({"channel_type": "other"}, {}),
        ({}, {"status": "revoked"}),
        ({}, {"verified_at": None}),
        ({}, {"employee_id": "admin"}),
    ],
)
def test_adapter_rejects_invalid_channel_binding(
    session: Session,
    client: TestClient,
    source_overrides: dict[str, Any],
    row_overrides: dict[str, Any],
) -> None:
    world, task, context = _queued_context(session, client)
    binding = EmployeeChannelBinding(
        employee_id=context.employee_id,
        channel_type="wechat",
        external_user_id="wx_p01_adapter",
        status="active",
        verified_at=datetime.now(UTC),
    )
    session.add(binding)
    session.flush()
    source = {
        "source_kind": "channel_binding",
        "company_id": context.company_id,
        "employee_id": context.employee_id,
        "channel_type": "wechat",
        "channel_binding_id": binding.id,
        "scopes": ["hub.read"],
    }
    task.result = {**task.result, "hub_authorization": source}
    session.flush()
    # Control: the unmodified binding is accepted.
    assert execute_internal_query(session, context).output["capability_count"] == 1

    task.result = {
        **task.result,
        "hub_authorization": {**source, **source_overrides},
    }
    for field, value in row_overrides.items():
        setattr(binding, field, world["org"].admin.id if value == "admin" else value)
    session.flush()

    _assert_adapter_rejects(session, context, "forbidden")


def test_token_revoked_after_queueing_blocks_execution(
    session: Session, client: TestClient
) -> None:
    world, task, context = _queued_context(session, client)
    org = world["org"]
    admin = Principal(employee_id=org.admin.id, company_id=org.company.id)
    # A second valid token passes entry authentication, so the rejection comes
    # from the revoked authorization source bound to the queued task.
    second = issue_token(
        session,
        principal=admin,
        employee_id=org.employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    revoke_token(
        session,
        principal=admin,
        token_id=world["employee"].token_id,
        reason="manual_revoke",
    )
    session.commit()

    res = _rest_execute(client, second, context.task_id)
    assert res.status_code == 401, res.text
    assert res.json()["error"]["code"] == "identity_unverified"
    _assert_adapter_rejects(session, context, "forbidden")
    session.refresh(task)
    assert task.state == "queued"
    assert _rest_result(client, second, context.task_id)["attempts"] == []


def test_contract_drift_after_queueing_blocks_execution(
    session: Session, client: TestClient
) -> None:
    world, task, context = _queued_context(session, client)
    token = world["employee"]
    capability_id = session.scalar(
        select(DispatchCapability.id).where(
            DispatchCapability.service_id == world["service"].id,
            DispatchCapability.tool_contract_id == CATALOG_READ_TOOL_CONTRACT_ID,
        )
    )

    drifted = detect_capability_drift(
        session, capability_id, observed_contract_hash="f" * 64
    )
    assert drifted.lifecycle_status == "SUSPENDED"
    assert drifted.suspension_reason == "contract_drift"
    session.commit()

    assert _rest_capabilities(client, token) == []
    res = _rest_execute(client, token, context.task_id)
    assert res.status_code == 404, res.text
    assert res.json()["error"]["code"] == "not_found"
    session.refresh(task)
    assert task.state == "queued"
    assert _rest_result(client, token, context.task_id)["attempts"] == []
