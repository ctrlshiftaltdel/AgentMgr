"""Default-closed switch for Nextcloud transfer-link tools (#233).

``files_upload`` and ``files_checkout`` are allowed only with the switch, a
sandbox Nextcloud URL and the dedicated test account configured.  The Hub and
the B2 relay share this check.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.governance.nextcloud_tool_ids import per_tool_spec_for_tool
from app.identity.models import EmployeeChannelBinding

__all__ = [
    "ENV_LINK_DELIVERY_ENABLED",
    "ENV_LINK_DELIVERY_SANDBOX_URL",
    "ENV_LINK_DELIVERY_TEST_UID",
    "LINK_TOOLS",
    "LinkDeliveryGate",
    "is_sole_test_account",
    "link_delivery_gate_from_env",
    "link_delivery_refusal",
]

ENV_LINK_DELIVERY_ENABLED = "AJAIMGR_NEXTCLOUD_LINK_DELIVERY_ENABLED"
ENV_LINK_DELIVERY_SANDBOX_URL = "AJAIMGR_NEXTCLOUD_LINK_DELIVERY_SANDBOX_URL"
ENV_LINK_DELIVERY_TEST_UID = "AJAIMGR_NEXTCLOUD_LINK_DELIVERY_TEST_UID"

LINK_TOOLS = frozenset({"files_upload", "files_checkout"})


def is_sole_test_account(
    session: Session, employee_id: int | None, test_uid: str
) -> bool:
    """True only if the test account is the employee's sole Nextcloud identity.

    A second active binding would let another account pass as this employee.
    """
    if employee_id is None:
        return False
    uids = session.scalars(
        select(EmployeeChannelBinding.external_user_id).where(
            EmployeeChannelBinding.employee_id == employee_id,
            EmployeeChannelBinding.channel_type == "nextcloud",
            EmployeeChannelBinding.status == "active",
        )
    ).all()
    return list(uids) == [test_uid]


@dataclass(frozen=True)
class LinkDeliveryGate:
    sandbox_url: str = field(repr=False)
    test_uid: str = field(repr=False)


def link_delivery_gate_from_env(
    environ: Mapping[str, str] | None = None,
) -> LinkDeliveryGate | None:
    """The configured gate, or ``None`` on any missing or invalid setting."""
    env = os.environ if environ is None else environ
    if env.get(ENV_LINK_DELIVERY_ENABLED, "").strip().lower() != "true":
        return None
    sandbox = env.get(ENV_LINK_DELIVERY_SANDBOX_URL, "").strip().rstrip("/")
    test_uid = env.get(ENV_LINK_DELIVERY_TEST_UID, "").strip()
    try:
        parts = urlsplit(sandbox)
    except ValueError:
        return None
    if (
        not test_uid
        or parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        return None
    return LinkDeliveryGate(sandbox_url=sandbox, test_uid=test_uid)


def _link_contract_ids() -> frozenset[str]:
    specs = (
        per_tool_spec_for_tool(tool, preview=preview)
        for tool in LINK_TOOLS
        for preview in (False, True)
    )
    return frozenset(spec.contract_id for spec in specs if spec is not None)


def link_delivery_refusal(
    session: Session, *, tool_contract_id: str, employee_id: int | None
) -> str | None:
    """Why this caller may not use the contract; ``None`` if it may."""
    if tool_contract_id not in _link_contract_ids():
        return None
    gate = link_delivery_gate_from_env()
    if gate is None:
        return "link_delivery_not_authorized"
    if not is_sole_test_account(session, employee_id, gate.test_uid):
        return "link_delivery_account_denied"
    return None
