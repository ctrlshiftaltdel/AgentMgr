"""Service-layer tests for the P5-1 optional natural-language submit path.

Runs against the isolated ``ajaimgr_test`` database.  The model boundary is
exercised with a scripted analyzer implementing the published Analyzer
interface; the hub-side guarantees under test are:
* shape/mutual-exclusion validation happens before auth and the model;
* authentication failures never reach the model;
* same-key dedupe resolves before the model (replay same text, 409 other);
* success routes through the deterministic structured channel with
  ``fields`` as payload and no free text stored;
* every model failure degrades to a needs_input envelope with zero rows.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from alembic import command
from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.analyzer import Capability, RoutingProposal
from app.api.errors import ApiError
from app.api.hub_auth import HubActor, authenticate_hub_token
from app.api.hub_service import submit_hub_request, submit_request
from app.db.models.organization import Company, Department, Employee
from app.dispatch.assembly import assemble_builtin_adapters
from app.dispatch.catalog import (
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.dispatch.contracts import InProcessAdapterSpec
from app.dispatch.registry import ConnectorRegistry, scoped_connector_registry
from app.expense.hub_adapter import (
    INTERNAL_REIMBURSEMENT_ADAPTER_ID,
    INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
)
from app.identity.authorization import Principal
from app.identity.hub_tokens import issue_token
from app.identity.models import EmployeeRole, Role
from app.plans.models import HubRequest
from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)
from app.tests.dispatch.helpers import capability_declaration


class _ScriptedAnalyzer:
    """Duck-typed Analyzer returning a canned proposal per call."""

    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome
        self.calls: list[dict[str, Any]] = []

    def propose(
        self,
        *,
        text: str,
        capabilities: Any,
        fields: Any,
    ) -> Any:
        self.calls.append(
            {
                "text": text,
                "capabilities": list(capabilities),
                "fields": dict(fields),
            }
        )
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


@pytest.fixture(scope="module", autouse=True)
def _schema(test_db_url: str) -> None:
    command.upgrade(alembic_config(), "head")


@pytest.fixture(scope="module")
def engine(test_db_url: str) -> Any:
    from sqlalchemy import create_engine

    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture()
def session(engine: Any) -> Any:
    reset_business_state(engine)
    seed_permission_catalog_if_schema_present(engine)
    with Session(engine) as sess:
        try:
            yield sess
        finally:
            sess.rollback()
            reset_business_state(engine)
            seed_permission_catalog_if_schema_present(engine)


def _seed_world(session: Session) -> dict[str, Any]:
    co = Company(name="Analyzer Co", status="active")
    session.add(co)
    session.flush()
    dept = Department(company_id=co.id, name="Ops")
    session.add(dept)
    session.flush()
    admin = Employee(
        company_id=co.id, department_id=dept.id, employee_no="AN-ADM", status="active"
    )
    requester = Employee(
        company_id=co.id, department_id=dept.id, employee_no="AN-REQ", status="active"
    )
    peer = Employee(
        company_id=co.id, department_id=dept.id, employee_no="AN-PEER", status="active"
    )
    session.add_all([admin, requester, peer])
    session.flush()
    sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    assert sysadmin_role is not None and emp_role is not None
    session.add_all([
        EmployeeRole(employee_id=admin.id, role_id=sysadmin_role.id),
        EmployeeRole(employee_id=requester.id, role_id=emp_role.id),
        EmployeeRole(employee_id=peer.id, role_id=emp_role.id),
    ])
    session.flush()

    svc = register_service(
        session,
        {
            "service_key": f"hub_analyzer_{uuid.uuid4().hex[:6]}",
            "name": "Hub Analyzer Service",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": INTERNAL_REIMBURSEMENT_ADAPTER_ID,
            "internal_adapter_version": INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
            "auth_mode": "none",
        },
        actor_id=admin.id,
    )
    svc = verify_service(session, svc.id, actor_id=admin.id)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin.id,
        company_ids=[co.id],
        expected_contract_hash=svc.contract_hash,
    )

    decl = capability_declaration(
        internal_operation="claim.read",
        risk={"level": "low", "side_effects": ["read_only"]},
        confirmation_policy="none",
        required_permissions=[],
    )
    decl.pop("request_template", None)
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id="analyzer.read_item",
        tool_contract_version="1.0.0",
        declaration=decl,
        actor_id=admin.id,
    )
    cap = verify_capability(session, cap.id, actor_id=admin.id)
    publish_capability(
        session,
        cap.id,
        approver_employee_id=admin.id,
        company_ids=[co.id],
        expected_contract_hash=cap.tool_contract_hash,
    )
    session.commit()
    return {"co": co, "admin": admin, "requester": requester, "peer": peer}


@pytest.fixture()
def world(session: Session) -> dict[str, Any]:
    return _seed_world(session)


def _actor(session: Session, world: dict[str, Any], employee: Employee) -> HubActor:
    tok = issue_token(
        session,
        principal=Principal(employee_id=world["admin"].id, company_id=world["co"].id),
        employee_id=employee.id,
        scopes=("hub.read", "hub.write"),
        ttl=3600,
    )
    return authenticate_hub_token(
        session, authorization=f"Bearer {tok.plaintext_token}"
    )


def _text_body(key: str, *, text: str = "帮我读取报销单 CLM-77 的详情") -> dict[str, Any]:
    return {"idempotency_key": key, "text": text, "fields": {"claim_id": "CLM-77"}}


def _analyzer() -> _ScriptedAnalyzer:
    return _ScriptedAnalyzer(RoutingProposal(action_id="analyzer.read_item"))


def _request_count(session: Session) -> int:
    return int(
        session.scalar(select(func.count()).select_from(HubRequest)) or 0
    )


# ---------------------------------------------------------------------------
# Shape validation (before auth and model)


def test_text_plus_structured_key_rejected(session: Session, world: dict[str, Any]) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    body = _text_body("k-x")
    body["payload"] = {}
    with pytest.raises(ApiError) as excinfo:
        submit_request(session, actor=actor, body=body, source="hub_api", analyzer=az)
    assert excinfo.value.status_code == 422
    assert excinfo.value.code == "invalid_request"
    assert az.calls == []


def test_fields_without_text_rejected(session: Session, world: dict[str, Any]) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    with pytest.raises(ApiError) as excinfo:
        submit_request(
            session,
            actor=actor,
            body={"idempotency_key": "k-f", "fields": {"claim_id": "C"}},
            source="hub_api",
            analyzer=az,
        )
    assert excinfo.value.status_code == 422
    assert az.calls == []


def test_fields_non_mapping_rejected(session: Session, world: dict[str, Any]) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    with pytest.raises(ApiError) as excinfo:
        submit_request(
            session,
            actor=actor,
            body={"idempotency_key": "k-g", "text": "读取", "fields": "claim_id"},
            source="hub_api",
            analyzer=az,
        )
    assert excinfo.value.status_code == 422
    assert az.calls == []


def test_text_length_limit(session: Session, world: dict[str, Any]) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    with pytest.raises(ApiError) as excinfo:
        submit_request(
            session,
            actor=actor,
            body={"idempotency_key": "k-l", "text": "x" * 2001},
            source="hub_api",
            analyzer=az,
        )
    assert excinfo.value.status_code == 422
    assert az.calls == []


def test_reserved_fields_key_rejected(session: Session, world: dict[str, Any]) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    body = _text_body("k-r")
    body["fields"] = {"claim_id": "C", "token": "secret-value"}
    with pytest.raises(ApiError) as excinfo:
        submit_request(session, actor=actor, body=body, source="hub_api", analyzer=az)
    assert excinfo.value.status_code == 422
    assert "token" in str(excinfo.value)
    assert az.calls == []


def test_analyzer_none_keeps_free_text_closed(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    with pytest.raises(ApiError) as excinfo:
        submit_request(
            session,
            actor=actor,
            body={"idempotency_key": "k-n", "text": "读取"},
            source="hub_api",
            analyzer=None,
        )
    assert excinfo.value.status_code == 422
    assert excinfo.value.code == "free_text_rejected"
    assert "structured" in excinfo.value.message
    assert "hub_tool_name" in excinfo.value.message
    assert _request_count(session) == 0


# ---------------------------------------------------------------------------
# Auth and dedupe precede the model


def test_auth_failure_before_model(session: Session, world: dict[str, Any]) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    from datetime import UTC, datetime, timedelta

    expired_now = datetime.now(UTC) + timedelta(hours=2)
    with pytest.raises(ApiError) as excinfo:
        submit_request(
            session,
            actor=actor,
            body=_text_body("k-auth"),
            source="hub_api",
            analyzer=az,
            now=expired_now,
        )
    assert excinfo.value.status_code == 401
    assert az.calls == []


def test_same_text_replay_skips_model(
    session: Session, world: dict[str, Any], engine: Any
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    first = submit_request(
        session,
        actor=actor,
        body=_text_body("k-replay"),
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    assert first["replayed"] is False
    assert first["task_id"]


    with Session(engine) as sess2:
        actor2 = _actor(sess2, world, world["requester"])
        second = submit_request(
            sess2,
            actor=actor2,
            body=_text_body("k-replay"),
            source="hub_api",
            analyzer=az,
        )
        sess2.commit()
    assert second["replayed"] is True
    assert second["request_id"] == first["request_id"]
    assert second["task_id"] == first["task_id"]
    assert len(az.calls) == 1


def test_same_key_different_text_conflicts_before_model(
    session: Session, world: dict[str, Any], engine: Any
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    first = submit_request(
        session,
        actor=actor,
        body=_text_body("k-conflict"),
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    assert first["replayed"] is False

    with Session(engine) as sess2:
        actor2 = _actor(sess2, world, world["requester"])
        other = _text_body("k-conflict", text=" completely different request body ")
        with pytest.raises(ApiError) as excinfo:
            submit_request(
                sess2, actor=actor2, body=other, source="hub_api", analyzer=az
            )
        sess2.rollback()
    assert excinfo.value.status_code == 409
    assert excinfo.value.code == "request_idempotency_conflict"
    assert len(az.calls) == 1



def test_same_text_same_key_different_fields_conflicts(
    session: Session, world: dict[str, Any], engine: Any
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    first = submit_request(
        session,
        actor=actor,
        body=_text_body("k-amount"),
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    assert first["replayed"] is False
    with Session(engine) as sess2:
        actor2 = _actor(sess2, world, world["requester"])
        body2 = _text_body("k-amount")
        body2["fields"] = {"claim_id": "CLM-88"}
        with pytest.raises(ApiError) as excinfo:
            submit_request(
                sess2, actor=actor2, body=body2, source="hub_api", analyzer=az
            )
        sess2.rollback()
    assert excinfo.value.status_code == 409
    assert excinfo.value.code == "request_idempotency_conflict"
    # Conflict resolved from the stored row: the model was not re-called.
    assert len(az.calls) == 1


def test_concurrent_same_key_serializes_before_model(
    session: Session, world: dict[str, Any], engine: Any
) -> None:
    import threading

    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    outcomes: list[Any] = []

    def _run(fields: dict[str, Any]) -> None:
        with Session(engine) as sess:
            # Token rows issued in the fixture session are not visible to a new
            # session until committed; each thread issues its own token locally.
            thread_actor = _actor(sess, world, world["requester"])
            body = _text_body("k-race")
            body["fields"] = fields
            try:
                outcomes.append(
                    submit_request(
                        sess,
                        actor=thread_actor,
                        body=body,
                        source="hub_api",
                        analyzer=az,
                    )
                )
                sess.commit()
            except ApiError as exc:
                sess.rollback()
                outcomes.append(exc)

    t1 = threading.Thread(target=_run, args=({"claim_id": "CLM-1"},))
    t2 = threading.Thread(target=_run, args=({"claim_id": "CLM-2"},))
    t1.start()
    t2.start()
    t1.join(timeout=30)
    t2.join(timeout=30)
    assert not t1.is_alive() and not t2.is_alive()
    # The advisory lock serializes the dedupe dimension before the model:
    # exactly one submission consults the model and creates; the loser
    # resolves 409 from the committed row without any model call.
    assert len(az.calls) == 1
    created = [o for o in outcomes if isinstance(o, dict)]
    conflicts = [o for o in outcomes if isinstance(o, ApiError)]
    assert len(created) == 1 and len(conflicts) == 1
    assert created[0]["replayed"] is False
    assert conflicts[0].status_code == 409
    assert conflicts[0].code == "request_idempotency_conflict"


def test_missing_required_fields_needs_input_no_request(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    result = submit_request(
        session,
        actor=actor,
        body={"idempotency_key": "k-miss", "text": "帮我读取报销单", "fields": {}},
        source="hub_api",
        analyzer=az,
    )
    assert result["status"] == "needs_input"
    assert result["next_action"] == "submit_structured"
    assert result["reason_code"] == "missing_required_fields"
    assert result["missing_fields"] == ["claim_id"]
    assert _request_count(session) == 0


def test_unsupported_payload_fields_needs_input_no_request(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    result = submit_request(
        session,
        actor=actor,
        body={
            "idempotency_key": "k-extra",
            "text": "帮我读取报销单 CLM-77 的详情",
            "fields": {"claim_id": "CLM-77", "bogus_field": 1},
        },
        source="hub_api",
        analyzer=az,
    )
    assert result["status"] == "needs_input"
    assert result["reason_code"] == "unsupported_payload_fields"
    assert result["unsupported_fields"] == ["bogus_field"]
    assert _request_count(session) == 0



def test_manual_structured_same_key_conflicts(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    first = submit_request(
        session,
        actor=actor,
        body=_text_body("k-manual"),
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    assert first["replayed"] is False
    with pytest.raises(ApiError) as excinfo:
        submit_hub_request(
            session,
            actor=actor,
            idempotency_key="k-manual",
            payload={"claim_id": "CLM-77"},
            hub_tool_name="analyzer.read_item",
            source="hub_api",
        )
    assert excinfo.value.status_code == 409
    assert excinfo.value.code == "request_idempotency_conflict"


def test_dedupe_scoped_to_principal(
    session: Session, world: dict[str, Any]
) -> None:
    req_actor = _actor(session, world, world["requester"])
    az = _analyzer()
    first = submit_request(
        session,
        actor=req_actor,
        body=_text_body("k-scope"),
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    assert first["replayed"] is False
    peer_actor = _actor(session, world, world["peer"])
    second = submit_request(
        session,
        actor=peer_actor,
        body=_text_body("k-scope"),
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    assert second["replayed"] is False
    assert second["request_id"] != first["request_id"]
    assert len(az.calls) == 2


# ---------------------------------------------------------------------------
# Model failure degradation


def test_model_exception_degrades_to_needs_input(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _ScriptedAnalyzer(TimeoutError("model timeout"))
    result = submit_request(
        session,
        actor=actor,
        body=_text_body("k-timeout"),
        source="hub_api",
        analyzer=az,
    )
    assert result == {
        "status": "needs_input",
        "next_action": "submit_structured",
        "reason_code": "analyzer_failed",
        "available_actions": ["analyzer.read_item"],
    }
    assert _request_count(session) == 0


def test_model_none_degrades_to_needs_input(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _ScriptedAnalyzer(None)
    result = submit_request(
        session,
        actor=actor,
        body=_text_body("k-none"),
        source="hub_api",
        analyzer=az,
    )
    assert result["status"] == "needs_input"
    assert result["next_action"] == "submit_structured"
    assert _request_count(session) == 0


def test_unknown_action_rejected_without_submit(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _ScriptedAnalyzer(RoutingProposal(action_id="ghost.not_published"))
    result = submit_request(
        session,
        actor=actor,
        body=_text_body("k-ghost"),
        source="hub_api",
        analyzer=az,
    )
    assert result["status"] == "needs_input"
    assert result["reason_code"] == "unknown_or_ambiguous_action"
    assert result["available_actions"] == ["analyzer.read_item"]
    assert _request_count(session) == 0


def test_non_string_action_rejected(session: Session, world: dict[str, Any]) -> None:
    actor = _actor(session, world, world["requester"])

    class _BadProposal:
        action_id = 123

    az = _ScriptedAnalyzer(_BadProposal())
    result = submit_request(
        session,
        actor=actor,
        body=_text_body("k-bad"),
        source="hub_api",
        analyzer=az,
    )
    assert result["status"] == "needs_input"
    assert _request_count(session) == 0


# ---------------------------------------------------------------------------
# Success path: deterministic structured channel, minimal projection


def test_success_routes_through_structured_channel(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    result = submit_request(
        session,
        actor=actor,
        body=_text_body("k-ok"),
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    assert result["replayed"] is False
    assert result["hub_tool_name"] == "analyzer.read_item"
    assert result["task_id"]

    row = session.scalar(
        select(HubRequest).where(HubRequest.request_id == result["request_id"])
    )
    assert row is not None
    # claim.read runs synchronously in-process, so the stored status
    # reflects the immediate adapter outcome; envelope must match row.
    assert result["request_status"] == row.status
    stored = row.normalized_input
    assert stored["payload"] == {"claim_id": "CLM-77"}
    assert "text" not in stored
    provenance = stored["analyzer_provenance"]
    assert provenance["origin"] == "hub.analyzer"
    import hashlib

    expected_digest = hashlib.sha256(
        "帮我读取报销单 CLM-77 的详情".strip().encode("utf-8")
    ).hexdigest()
    assert provenance["text_sha256"] == expected_digest


def test_projection_is_minimal_and_passes_fields(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    submit_request(
        session,
        actor=actor,
        body=_text_body("k-proj"),
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    call = az.calls[0]
    assert call["text"] == "帮我读取报销单 CLM-77 的详情"
    assert call["fields"] == {"claim_id": "CLM-77"}
    caps = call["capabilities"]
    assert [c.action_id for c in caps] == ["analyzer.read_item"]
    assert isinstance(caps[0], Capability)
    assert caps[0].required_fields == ("claim_id",)
    assert caps[0].allowed_fields == ("claim_id",)


def test_structured_body_with_analyzer_skips_model(
    session: Session, world: dict[str, Any]
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    body = {
        "idempotency_key": "k-structured",
        "payload": {"claim_id": "CLM-1"},
        "hub_tool_name": "analyzer.read_item",
    }
    result = submit_request(
        session,
        actor=actor,
        body=body,
        source="hub_api",
        analyzer=az,
    )
    session.commit()
    assert result["replayed"] is False
    assert result["task_id"]
    assert az.calls == []


# ---------------------------------------------------------------------------
# Abnormal published catalog entries must degrade to needs_input, never 500


def _probe_adapter_spec() -> InProcessAdapterSpec:
    return InProcessAdapterSpec(
        adapter_id=f"internal.analyzer_probe_{uuid.uuid4().hex[:6]}",
        version="1.0.0",
        operations=frozenset({"probe.read"}),
    )


def _registry_with(spec: InProcessAdapterSpec) -> ConnectorRegistry:
    registry = ConnectorRegistry()
    assemble_builtin_adapters(registry)
    registry.register(spec)
    return registry


def _seed_probe_org(session: Session) -> dict[str, Any]:
    """A minimal company without the valid claim.read capability."""
    co = Company(name="Analyzer Probe Co", status="active")
    session.add(co)
    session.flush()
    dept = Department(company_id=co.id, name="Probe Ops")
    session.add(dept)
    session.flush()
    admin = Employee(
        company_id=co.id, department_id=dept.id, employee_no="PRB-ADM", status="active"
    )
    requester = Employee(
        company_id=co.id, department_id=dept.id, employee_no="PRB-REQ", status="active"
    )
    session.add_all([admin, requester])
    session.flush()
    sysadmin_role = session.scalar(select(Role).where(Role.name == "sysadmin"))
    emp_role = session.scalar(select(Role).where(Role.name == "employee"))
    assert sysadmin_role is not None and emp_role is not None
    session.add_all([
        EmployeeRole(employee_id=admin.id, role_id=sysadmin_role.id),
        EmployeeRole(employee_id=requester.id, role_id=emp_role.id),
    ])
    session.flush()
    return {"co": co, "admin": admin, "requester": requester}


def _seed_probe_capability(
    session: Session,
    org: dict[str, Any],
    spec: InProcessAdapterSpec,
    *,
    tool_contract_id: str,
    properties: dict[str, Any],
) -> None:
    """Publish one internal capability whose schema fields bypass the
    deterministic internal-operation whitelist (probe.read is not listed in
    the hub service whitelist), so the analyzer projection sees them raw."""
    admin = org["admin"]
    co = org["co"]
    svc = register_service(
        session,
        {
            "service_key": f"analyzer_probe_{uuid.uuid4().hex[:6]}",
            "name": "Analyzer Probe Service",
            "transport_protocol": "internal_in_process",
            "driver_kind": "internal_in_process",
            "internal_adapter_id": spec.adapter_id,
            "internal_adapter_version": spec.version,
            "auth_mode": "none",
        },
        actor_id=admin.id,
    )
    svc = verify_service(session, svc.id, actor_id=admin.id)
    svc = publish_service(
        session,
        svc.id,
        approver_employee_id=admin.id,
        company_ids=[co.id],
        expected_contract_hash=svc.contract_hash,
    )
    decl = capability_declaration(
        internal_operation="probe.read",
        risk={"level": "low", "side_effects": ["read_only"]},
        confirmation_policy="none",
        required_permissions=[],
    )
    decl.pop("request_template", None)
    decl["input_schema"] = {
        "type": "object",
        "properties": properties,
        "required": [],
        "additionalProperties": False,
    }
    cap = register_capability(
        session,
        service_id=svc.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version="1.0.0",
        declaration=decl,
        actor_id=admin.id,
    )
    cap = verify_capability(session, cap.id, actor_id=admin.id)
    publish_capability(
        session,
        cap.id,
        approver_employee_id=admin.id,
        company_ids=[co.id],
        expected_contract_hash=cap.tool_contract_hash,
    )


def test_overwide_catalog_fields_degrade_to_needs_input(
    session: Session, world: dict[str, Any]
) -> None:
    """A published declaration with more field names than the analyzer
    projection allows must be skipped (not crash the submit): with no other
    capability the caller gets needs_input and the model is never called."""
    spec = _probe_adapter_spec()
    registry = _registry_with(spec)
    org = _seed_probe_org(session)
    with scoped_connector_registry(registry):
        _seed_probe_capability(
            session,
            org,
            spec,
            tool_contract_id="analyzer.wide_probe",
            properties={
                f"probe_field_{index:02d}": {"type": "string"}
                for index in range(33)
            },
        )
        session.commit()
        actor = _actor(session, org, org["requester"])
        az = _ScriptedAnalyzer(RoutingProposal(action_id="analyzer.wide_probe"))
        result = submit_request(
            session,
            actor=actor,
            body=_text_body("k-wide"),
            source="hub_api",
            analyzer=az,
        )
        session.commit()
    assert result["status"] == "needs_input"
    assert result["reason_code"] == "no_available_capabilities"
    assert result["available_actions"] == []
    assert _request_count(session) == 0
    assert az.calls == []


def test_unsafe_catalog_field_names_skipped_without_breaking_valid(
    session: Session, world: dict[str, Any]
) -> None:
    """An unsafe field name in a published declaration skips only that
    capability; the valid capability stays visible and routable, and the
    abnormal action id never appears in available_actions."""
    spec = _probe_adapter_spec()
    registry = _registry_with(spec)
    with scoped_connector_registry(registry):
        _seed_probe_capability(
            session,
            world,
            spec,
            tool_contract_id="analyzer.bad_probe",
            properties={"claim id": {"type": "string"}, "ok_field": {"type": "string"}},
        )
        session.commit()
        actor = _actor(session, world, world["requester"])
        az = _ScriptedAnalyzer(RoutingProposal(action_id="analyzer.bad_probe"))
        blocked = submit_request(
            session,
            actor=actor,
            body=_text_body("k-badname"),
            source="hub_api",
            analyzer=az,
        )
        assert blocked["status"] == "needs_input"
        assert blocked["reason_code"] == "unknown_or_ambiguous_action"
        assert blocked["available_actions"] == ["analyzer.read_item"]
        assert _request_count(session) == 0
        good = _ScriptedAnalyzer(RoutingProposal(action_id="analyzer.read_item"))
        ok = submit_request(
            session,
            actor=actor,
            body=_text_body("k-goodname"),
            source="hub_api",
            analyzer=good,
        )
        session.commit()
    assert ok["replayed"] is False
    assert ok["task_id"]
    assert [c.action_id for c in good.calls[0]["capabilities"]] == [
        "analyzer.read_item"
    ]


# ---------------------------------------------------------------------------
# Replay comparison uses the project canonical hash (bool != numeric)


def test_replay_distinguishes_bool_from_numeric_fields(
    session: Session, world: dict[str, Any], engine: Any
) -> None:
    actor = _actor(session, world, world["requester"])
    az = _analyzer()
    body = _text_body("k-boolnum")
    body["fields"] = {"claim_id": 1}
    first = submit_request(
        session, actor=actor, body=body, source="hub_api", analyzer=az
    )
    session.commit()
    assert first["replayed"] is False

    with Session(engine) as sess2:
        actor2 = _actor(sess2, world, world["requester"])
        same = _text_body("k-boolnum")
        same["fields"] = {"claim_id": 1}
        replayed = submit_request(
            sess2, actor=actor2, body=same, source="hub_api", analyzer=az
        )
        sess2.commit()
    assert replayed["replayed"] is True
    assert replayed["request_id"] == first["request_id"]

    # Python equality collapses True == 1; the canonical (RFC 8785) hash
    # serializes true and 1 differently, so this must be a 409 conflict.
    with Session(engine) as sess3:
        actor3 = _actor(sess3, world, world["requester"])
        boolean = _text_body("k-boolnum")
        boolean["fields"] = {"claim_id": True}
        with pytest.raises(ApiError) as excinfo:
            submit_request(
                sess3, actor=actor3, body=boolean, source="hub_api", analyzer=az
            )
        sess3.rollback()
    assert excinfo.value.status_code == 409
    assert excinfo.value.code == "request_idempotency_conflict"
    # All three attempts resolved from the stored row; the model ran once.
    assert len(az.calls) == 1
