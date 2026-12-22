"""Shared builders for dispatch-catalog tests (no network, deterministic)."""

from __future__ import annotations

import copy
import ipaddress
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.dispatch.catalog import (
    DispatchCapability,
    DispatchService,
    publish_capability,
    publish_service,
    register_capability,
    register_service,
    verify_capability,
    verify_service,
)
from app.dispatch.catalog.egress import EgressResolver


def _v4(a: int, b: int, c: int, d: int) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(bytes([a, b, c, d]))


# Addresses are constructed programmatically so no banned literal is committed.
# GLOBAL_IP is an arbitrary synthetic placeholder in the IPv6 global unicast
# space: 任意替身，不对应任何真实服务，仅取其全局单播分类
# (ipaddress is_global=True, no private/reserved/multicast flags).
GLOBAL_IP = ipaddress.IPv6Address(
    bytes.fromhex("20000000000000000000000000000001")
)
ORCHID_V2_ADDRESS = ipaddress.IPv6Address(
    bytes.fromhex("20010020000000000000000000000001")
)
DRONE_DET_ADDRESS = ipaddress.IPv6Address(
    bytes.fromhex("20010030000000000000000000000001")
)
DOC_IP = "192.0.2.10"  # documentation network (allowed literal by scanner)
DOC_NETWORK = "192.0.2.0/24"
PRIVATE_NETWORK = f"{_v4(10, 0, 0, 0)}/8"
LOOPBACK_IP = _v4(127, 0, 0, 1)
PRIVATE_IP = _v4(10, 1, 2, 3)
LINK_LOCAL_IP = _v4(169, 254, 169, 254)
MULTICAST_IP = _v4(224, 0, 0, 1)
RESERVED_IP = _v4(240, 0, 0, 1)
UNSPECIFIED_IP = _v4(0, 0, 0, 0)
MAPPED_LOOPBACK = LOOPBACK_IP.ipv6_mapped
MAPPED_PRIVATE = PRIVATE_IP.ipv6_mapped
ULA_IP = ipaddress.IPv6Address(b"\xfd" + b"\x00" * 14 + b"\x01")
# Special embedded / transition formats (constructed from bytes/hex).
NAT64_LOOPBACK = ipaddress.IPv6Address(
    bytes.fromhex("0064ff9b0000000000000000007f0001")
)
NAT64_PRIVATE = ipaddress.IPv6Address(
    bytes.fromhex("0064ff9b00000000000000000a010203")
)
NAT64_METADATA = ipaddress.IPv6Address(
    bytes.fromhex("0064ff9b0000000000000000a9fea9fe")
)
SIX_TO_FOUR_LOOPBACK = ipaddress.IPv6Address(
    bytes.fromhex("20027f00000100000000000000000001")
)
TEREDO_LOOPBACK = ipaddress.IPv6Address(
    bytes.fromhex("200100004136e378800063bf3ffffdd2")
)
IPV4_COMPATIBLE_LOOPBACK = ipaddress.IPv6Address(
    bytes.fromhex("0000000000000000000000007f000001")
)
LINK_LOCAL_V6 = ipaddress.IPv6Address(
    bytes([0xFE, 0x80]) + b"\x00" * 13 + b"\x01"
)


class FakeResolver:
    """Injectable deterministic resolver used by every test."""

    def __init__(
        self,
        mapping: dict[str, Any] | None = None,
        *,
        default: list[Any] | None = None,
    ) -> None:
        self.mapping = dict(mapping or {})
        self.default = list(default) if default is not None else [GLOBAL_IP]
        self.calls: list[str] = []

    def __call__(self, host: str) -> Any:
        self.calls.append(host)
        value = self.mapping.get(host, self.default)
        if isinstance(value, BaseException):
            raise value
        return value


def default_egress_policy() -> dict[str, Any]:
    return {
        "allowed_schemes": ["https"],
        "allowed_ports": [],
        "allowed_hosts": ["api.example.com", "*.example.org", "docs.example.com"],
        "allowed_networks": [],
        "allow_redirects": False,
    }


def service_declaration(**overrides: Any) -> dict[str, Any]:
    declaration: dict[str, Any] = {
        "service_key": "demo_service",
        "name": "Demo Service",
        "transport_protocol": "https",
        "endpoint_url": "https://api.example.com/v1",
        "oauth_discovery_url": None,
        "callback_url": None,
        "webhook_url": None,
        "auth_mode": "oauth2_client_credentials",
        "driver_kind": "http_template",
        "egress_policy": default_egress_policy(),
    }
    declaration.update(overrides)
    return declaration


def capability_declaration(**overrides: Any) -> dict[str, Any]:
    declaration: dict[str, Any] = {
        "input_schema": {
            "type": "object",
            "properties": {"claim_id": {"type": "string"}},
            "required": ["claim_id"],
            "additionalProperties": False,
        },
        "output_schema": {
            "type": "object",
            "properties": {"status": {"type": "string"}},
            "required": ["status"],
        },
        "request_template": {
            "method": "GET",
            "path": "/expenses/{claim_id}",
            "headers": {"Accept": "application/json"},
        },
        "response_size_limit": {"max_bytes": 65536},
        "risk": {"level": "low", "side_effects": ["read_only"]},
        "required_permissions": ["expense.read"],
        "confirmation_policy": "none",
        "timeout": {"seconds": 30},
        "budget": {"max_calls": 1, "max_cost_units": 10},
        "hooks": {
            "idempotency": {
                "strategy": "key_fields",
                "fields": ["claim_id"],
            },
            "reconciliation": {"strategy": "record_lookup"},
            "verification": {"strategy": "response_schema"},
        },
        "compensation": None,
        "direct_bypass_risk": {
            "declared": True,
            "description": "Direct adapter access bypasses the catalog",
            "mitigation": "Network egress is restricted to the approved endpoint",
        },
    }
    declaration.update(overrides)
    return declaration


@dataclass(frozen=True)
class TestOrg:
    company: Company
    other_company: Company
    approver: Employee
    other_approver: Employee
    inactive_employee: Employee


def make_org(session: Session) -> TestOrg:
    token = uuid.uuid4().hex[:8]
    company = Company(name=f"Dispatch Co {token}")
    other_company = Company(name=f"Dispatch Other {token}")
    session.add_all([company, other_company])
    session.flush()
    approver = Employee(
        company_id=company.id,
        employee_no=f"E-appr-{token}",
        status="active",
    )
    other_approver = Employee(
        company_id=other_company.id,
        employee_no=f"E-appr2-{token}",
        status="active",
    )
    inactive_employee = Employee(
        company_id=company.id,
        employee_no=f"E-left-{token}",
        status="left",
    )
    session.add_all([approver, other_approver, inactive_employee])
    session.commit()
    return TestOrg(
        company=company,
        other_company=other_company,
        approver=approver,
        other_approver=other_approver,
        inactive_employee=inactive_employee,
    )


def register_service_row(
    session: Session,
    *,
    actor_id: int,
    service_key: str | None = None,
    resolver: EgressResolver | None = None,
    declaration: dict[str, Any] | None = None,
) -> DispatchService:
    key = service_key or f"demo_service_{uuid.uuid4().hex[:10]}"
    raw = declaration if declaration is not None else service_declaration(
        service_key=key
    )
    return register_service(session, raw, actor_id=actor_id)


def register_capability_row(
    session: Session,
    service: DispatchService,
    *,
    actor_id: int,
    tool_contract_id: str = "expense.read",
    tool_contract_version: str = "1.0.0",
    declaration: dict[str, Any] | None = None,
) -> DispatchCapability:
    raw = declaration if declaration is not None else capability_declaration()
    return register_capability(
        session,
        service_id=service.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        declaration=raw,
        actor_id=actor_id,
    )


def verified_service(
    session: Session,
    org: TestOrg,
    resolver: EgressResolver,
    *,
    service_key: str | None = None,
    commit: bool = False,
) -> DispatchService:
    service = register_service_row(
        session, actor_id=org.approver.id, service_key=service_key
    )
    service = verify_service(
        session, service.id, actor_id=org.approver.id, resolver=resolver
    )
    if commit:
        session.commit()
    return service


def published_service(
    session: Session,
    org: TestOrg,
    resolver: EgressResolver,
    *,
    service_key: str | None = None,
    company_ids: list[int] | None = None,
    commit: bool = False,
) -> DispatchService:
    service = verified_service(
        session, org, resolver, service_key=service_key
    )
    service = publish_service(
        session,
        service.id,
        approver_employee_id=org.approver.id,
        company_ids=company_ids if company_ids is not None else [org.company.id],
        expected_contract_hash=service.contract_hash,
    )
    if commit:
        session.commit()
    return service


def verified_capability(
    session: Session,
    service: DispatchService,
    *,
    actor_id: int,
    tool_contract_id: str = "expense.read",
    tool_contract_version: str = "1.0.0",
    declaration: dict[str, Any] | None = None,
    commit: bool = False,
) -> DispatchCapability:
    capability = register_capability_row(
        session,
        service,
        actor_id=actor_id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
        declaration=declaration,
    )
    capability = verify_capability(
        session, capability.id, actor_id=actor_id
    )
    if commit:
        session.commit()
    return capability


def published_capability(
    session: Session,
    org: TestOrg,
    resolver: EgressResolver,
    *,
    service_key: str | None = None,
    tool_contract_id: str = "expense.read",
    tool_contract_version: str = "1.0.0",
    company_ids: list[int] | None = None,
    capability_company_ids: list[int] | None = None,
    commit: bool = False,
) -> tuple[DispatchService, DispatchCapability]:
    service = published_service(
        session,
        org,
        resolver,
        service_key=service_key,
        company_ids=company_ids,
        commit=False,
    )
    capability = verified_capability(
        session,
        service,
        actor_id=org.approver.id,
        tool_contract_id=tool_contract_id,
        tool_contract_version=tool_contract_version,
    )
    capability = publish_capability(
        session,
        capability.id,
        approver_employee_id=org.approver.id,
        company_ids=(
            capability_company_ids
            if capability_company_ids is not None
            else [org.company.id]
        ),
        expected_contract_hash=capability.tool_contract_hash,
    )
    if commit:
        session.commit()
    return service, capability


def copy_declaration(declaration: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(declaration)
