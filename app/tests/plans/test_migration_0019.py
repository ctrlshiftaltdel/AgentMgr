"""Migration 0019 round-trip, CHECK constraints, and trigger immutability tests."""

from __future__ import annotations

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, ProgrammingError

from app.tests.conftest import (
    alembic_config,
    reset_business_state,
    seed_permission_catalog_if_schema_present,
)

PREV_REV = "0018_hub_tokens"
TARGET_REV = "0019_requests_and_ops"
NEW_TABLES = {"requests", "business_operations", "business_operation_tasks"}


def _tables(engine: Engine) -> set[str]:
    return set(inspect(engine).get_table_names())


def test_migration_0019_roundtrip_and_constraints(test_db_url: str) -> None:
    engine = create_engine(test_db_url)
    cfg = alembic_config()
    try:
        command.downgrade(cfg, PREV_REV)
        assert NEW_TABLES.isdisjoint(_tables(engine))

        command.upgrade(cfg, TARGET_REV)
        assert NEW_TABLES.issubset(_tables(engine))

        # Check downgrade drops all three tables cleanly.
        command.downgrade(cfg, PREV_REV)
        assert NEW_TABLES.isdisjoint(_tables(engine))

        # Re-upgrade back to head and verify zero autogenerate drift.
        command.upgrade(cfg, "head")
        assert NEW_TABLES.issubset(_tables(engine))
        command.check(cfg)
    finally:
        command.upgrade(cfg, "head")
        engine.dispose()


def test_migration_0019_immutability_and_delete_triggers(test_db_url: str) -> None:
    engine = create_engine(test_db_url)
    try:
        command.upgrade(alembic_config(), "head")
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)

        with engine.begin() as conn:
            company_id = conn.scalar(
                text("INSERT INTO companies (name) VALUES ('Trig Co') RETURNING id")
            )
            emp_id = conn.scalar(
                text(
                    "INSERT INTO employees (company_id, employee_no, status) "
                    "VALUES (:cid, 'EMP-T1', 'active') RETURNING id"
                ),
                {"cid": company_id},
            )
            svc_id = conn.scalar(
                text(
                    "INSERT INTO dispatch_services (service_key, declaration) "
                    "VALUES ('trig_svc', '{}'::jsonb) RETURNING id"
                )
            )
            req_id = conn.scalar(
                text(
                    "INSERT INTO requests "
                    "(request_id, company_id, requester_principal_id, source, "
                    "idempotency_key, input_hash, normalized_input) "
                    "VALUES ('req_trig_0001', :cid, 'emp_1', 'hub_mcp', 'idem_1', "
                    "repeat('a', 64), CAST(:norm_input AS jsonb)) RETURNING id"
                ),
                {"cid": company_id, "norm_input": '{"x":1}'},
            )
            op_id = conn.scalar(
                text(
                    "INSERT INTO business_operations "
                    "(operation_id, company_id, service_id, operation_key, "
                    "key_origin, business_domain, action, operation_fingerprint, canonical_content) "
                    "VALUES ('op_trig_0001', :cid, :sid, :op_key, "
                    "'natural', 'finance', 'draft', repeat('b', 64), CAST(:content AS jsonb)) RETURNING id"
                ),
                {
                    "cid": company_id,
                    "sid": svc_id,
                    "op_key": "finance:draft:1",
                    "content": '{"a":1}',
                },
            )
            conn.execute(
                text(
                    "INSERT INTO tasks "
                    "(company_id, task_id, idempotency_key, request_hash, goal_hash, "
                    "correlation_id, requester_principal_id, requester_employee_id, "
                    "owner_principal_id, owner_employee_id, owner_account_status, "
                    "assignee_principal_id, executor_principal_id, "
                    "executor_principal_type, summary, goal, priority, priority_requested, "
                    "execution_mode, resource_scope, requested_capabilities, "
                    "policy_set_id, state, payload, payload_hash) "
                    "VALUES (:cid, 'task_trig_0001', 'idem_task_trig_1', "
                    "'sha256:' || repeat('c', 64), 'sha256:' || repeat('d', 64), "
                    "'corr_trig_0001', 'prin_trig_0001', :eid, 'prin_trig_0001', :eid, "
                    "'active', 'prin_trig_0001', 'prin_trig_0001', 'person', 'sum', "
                    "'{\"summary\":\"s\"}'::jsonb, 'normal', 'normal', 'advisory', "
                    "'{}'::jsonb, '[\"x.read@1.0.0\"]'::jsonb, 'polset_1', 'draft', "
                    "'{}'::jsonb, 'sha256:' || repeat('e', 64))"
                ),
                {"cid": company_id, "eid": emp_id},
            )
            link_id = conn.scalar(
                text(
                    "INSERT INTO business_operation_tasks "
                    "(company_id, operation_id, request_id, task_id, call_role) "
                    "VALUES (:cid, :oid, :rid, 'task_trig_0001', 'primary_write') RETURNING id"
                ),
                {"cid": company_id, "oid": op_id, "rid": req_id},
            )

        # Mutating immutable columns or deleting rows must fail closed.
        with pytest.raises((IntegrityError, ProgrammingError)):
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE requests SET input_hash = repeat('f', 64) WHERE id = :id"),
                    {"id": req_id},
                )
        with pytest.raises((IntegrityError, ProgrammingError)):
            with engine.begin() as conn:
                conn.execute(
                    text("DELETE FROM requests WHERE id = :id"),
                    {"id": req_id},
                )
        with pytest.raises((IntegrityError, ProgrammingError)):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE business_operations "
                        "SET operation_fingerprint = repeat('f', 64) WHERE id = :id"
                    ),
                    {"id": op_id},
                )
        with pytest.raises((IntegrityError, ProgrammingError)):
            with engine.begin() as conn:
                conn.execute(
                    text("DELETE FROM business_operations WHERE id = :id"),
                    {"id": op_id},
                )
        with pytest.raises((IntegrityError, ProgrammingError)):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE business_operation_tasks "
                        "SET call_role = 'preview' WHERE id = :id"
                    ),
                    {"id": link_id},
                )
        with pytest.raises((IntegrityError, ProgrammingError)):
            with engine.begin() as conn:
                conn.execute(
                    text("DELETE FROM business_operation_tasks WHERE id = :id"),
                    {"id": link_id},
                )

        # Mutable status columns remain updatable.
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE requests SET status = 'in_progress' WHERE id = :id"),
                {"id": req_id},
            )
            conn.execute(
                text(
                    "UPDATE business_operations "
                    "SET status = 'in_flight', active_writer_task_id = 'task_trig_0001' "
                    "WHERE id = :id"
                ),
                {"id": op_id},
            )

        # Composite company FKs reject cross-company links at DB level.
        with engine.begin() as conn:
            other_co_id = conn.scalar(
                text("INSERT INTO companies (name) VALUES ('Trig Co Other') RETURNING id")
            )
            other_req_id = conn.scalar(
                text(
                    "INSERT INTO requests "
                    "(request_id, company_id, requester_principal_id, source, "
                    "idempotency_key, input_hash, normalized_input) "
                    "VALUES ('req_trig_other', :cid, 'emp_other', 'hub_mcp', 'idem_other', "
                    "repeat('a', 64), CAST(:norm_input AS jsonb)) RETURNING id"
                ),
                {"cid": other_co_id, "norm_input": '{"x": 2}'},
            )
        with pytest.raises(IntegrityError, match="fk_business_operations_first_request_company"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO business_operations "
                        "(operation_id, company_id, service_id, operation_key, "
                        "key_origin, business_domain, action, operation_fingerprint, "
                        "canonical_content, first_request_id) "
                        "VALUES ('op_trig_xco', :cid, :sid, :op_key, 'natural', "
                        "'finance', 'draft', repeat('b', 64), CAST(:content AS jsonb), :rid)"
                    ),
                    {
                        "cid": company_id,
                        "sid": svc_id,
                        "op_key": "finance:draft:xco",
                        "content": '{"a": 1}',
                        "rid": other_req_id,
                    },
                )
        with pytest.raises(IntegrityError, match="fk_business_operations_parent_company"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO business_operations "
                        "(operation_id, company_id, service_id, operation_key, "
                        "key_origin, business_domain, action, operation_fingerprint, "
                        "canonical_content, parent_operation_id, relation_kind) "
                        "VALUES ('op_trig_xparent', :cid, :sid, :op_key, 'natural', "
                        "'finance', 'draft', repeat('b', 64), CAST(:content AS jsonb), :pid, 'replacement')"
                    ),
                    {
                        "cid": other_co_id,
                        "sid": svc_id,
                        "op_key": "finance:draft:xparent",
                        "content": '{"a": 1}',
                        "pid": op_id,
                    },
                )
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO tasks "
                    "(company_id, task_id, idempotency_key, request_hash, goal_hash, "
                    "correlation_id, requester_principal_id, requester_employee_id, "
                    "owner_principal_id, owner_employee_id, owner_account_status, "
                    "assignee_principal_id, executor_principal_id, "
                    "executor_principal_type, summary, goal, priority, priority_requested, "
                    "execution_mode, resource_scope, requested_capabilities, "
                    "policy_set_id, state, payload, payload_hash) "
                    "VALUES (:cid, 'task_trig_0002', 'idem_task_trig_2', "
                    "'sha256:' || repeat('1', 64), 'sha256:' || repeat('2', 64), "
                    "'corr_trig_0002', 'prin_trig_0001', :eid, 'prin_trig_0001', :eid, "
                    "'active', 'prin_trig_0001', 'prin_trig_0001', 'person', 'sum 2', "
                    "'{\"summary\":\"s2\"}'::jsonb, 'normal', 'normal', 'advisory', "
                    "'{}'::jsonb, '[\"x.read@1.0.0\"]'::jsonb, 'polset_1', 'draft', "
                    "'{}'::jsonb, 'sha256:' || repeat('3', 64))"
                ),
                {"cid": company_id, "eid": emp_id},
            )
        with pytest.raises(IntegrityError, match="fk_business_operation_tasks_request_company"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO business_operation_tasks "
                        "(company_id, operation_id, request_id, task_id, call_role) "
                        "VALUES (:cid, :oid, :rid, 'task_trig_0002', 'preview')"
                    ),
                    {"cid": company_id, "oid": op_id, "rid": other_req_id},
                )
    finally:
        reset_business_state(engine)
        seed_permission_catalog_if_schema_present(engine)
        engine.dispose()
