"""Hub-side helpers for Nextcloud online relay requests (#171, A-Web).

The Hub never executes an online Nextcloud tool and never sees a Nextcloud
credential.  It freezes a static preview + write plan, creates the P4-3
``OnlineHandoff`` and hands the requester a link to the isolated B2 relay.
The link is built only from injected configuration, never from request data.

The switch is off by default.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dispatch.catalog.models import DispatchService
from app.governance.principal import GovernancePrincipal
from app.plans import handoffs
from app.plans.models import OnlineHandoff, Plan, PlanStep
from app.plans.proposals import NormalizedProposalStep

__all__ = [
    "NextcloudRelayConfig",
    "configure_nextcloud_relay",
    "ensure_relay_handoff",
    "find_forbidden_relay_key",
    "find_relay_steps",
    "get_nextcloud_relay_config",
    "is_online_nextcloud_capability",
    "project_relay",
    "static_relay_steps",
]

_ENABLED_ENV = "AJAIMGR_HUB_NEXTCLOUD_RELAY_ENABLED"
_BASE_URL_ENV = "AJAIMGR_HUB_NEXTCLOUD_RELAY_BASE_URL"
# Mirrors aweb_handoff_path() of the B2 A-Web router; app.plans cannot import it.
_RELAY_PATH = "/aweb/nextcloud/handoffs/"
_FORBIDDEN_RELAY_KEYS = frozenset(
    {
        "confirm",
        "plan_state",
        "handoff_id",
        "handoff_url",
        "relay_url",
        "relay_base_url",
        "callback_url",
        "redirect_uri",
    }
)


@dataclass(frozen=True)
class NextcloudRelayConfig:
    """Deployment-injected relay switch and B2 base URL."""

    enabled: bool = False
    base_url: str | None = None

    def __post_init__(self) -> None:
        if not self.enabled:
            return
        parts = urlsplit(self.base_url or "")
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or "?" in (self.base_url or "")
            or "#" in (self.base_url or "")
        ):
            raise ValueError(
                "relay base_url must be https without userinfo, query or fragment"
            )


_injected: NextcloudRelayConfig | None = None


def configure_nextcloud_relay(config: NextcloudRelayConfig | None) -> None:
    """Inject the configuration; ``None`` restores the environment default."""

    global _injected
    _injected = config


def get_nextcloud_relay_config() -> NextcloudRelayConfig:
    if _injected is not None:
        return _injected
    enabled = os.environ.get(_ENABLED_ENV, "").strip().lower() in {"1", "true"}
    try:
        return NextcloudRelayConfig(
            enabled=enabled,
            base_url=os.environ.get(_BASE_URL_ENV, "").strip() or None,
        )
    except ValueError:
        return NextcloudRelayConfig()


def is_online_nextcloud_capability(driver_kind: str | None, contract_id: str) -> bool:
    return driver_kind == "mcp_streamable_http" and contract_id.startswith("nextcloud.")


def find_forbidden_relay_key(value: Any) -> str | None:
    """Return the first control or link key a caller tried to supply."""

    if isinstance(value, Mapping):
        for key, item in value.items():
            if str(key).strip().lower() in _FORBIDDEN_RELAY_KEYS:
                return str(key)
            found = find_forbidden_relay_key(item)
            if found is not None:
                return found
    elif isinstance(value, (list, tuple)):
        for item in value:
            found = find_forbidden_relay_key(item)
            if found is not None:
                return found
    return None


def static_relay_steps(
    *,
    write_hub_tool_name: str,
    preview_hub_tool_name: str,
    arguments: Mapping[str, Any],
) -> list[NormalizedProposalStep]:
    """Expand one online write into the preview + write pair a handoff requires."""

    return [
        NormalizedProposalStep(
            step_id="preview",
            action_id=preview_hub_tool_name,
            depends_on=(),
            arguments=dict(arguments),
        ),
        NormalizedProposalStep(
            step_id="write",
            action_id=write_hub_tool_name,
            depends_on=("preview",),
            arguments=dict(arguments),
        ),
    ]


def find_relay_steps(
    session: Session, *, plan: Plan
) -> list[tuple[PlanStep, PlanStep]]:
    """Return ``(write, preview)`` pairs of online Nextcloud steps in a plan."""

    steps = session.scalars(
        select(PlanStep)
        .where(
            PlanStep.company_id == plan.company_id,
            PlanStep.plan_row_id == plan.id,
        )
        .order_by(PlanStep.step_order.asc())
    ).all()
    by_step_id = {step.step_id: step for step in steps}
    pairs: list[tuple[PlanStep, PlanStep]] = []
    for write in steps:
        if write.call_role != "primary_write":
            continue
        service = session.get(DispatchService, write.service_id)
        if service is None or not is_online_nextcloud_capability(
            service.driver_kind, write.tool_contract_id
        ):
            continue
        previews = [
            by_step_id[dep]
            for dep in write.depends_on or ()
            if dep in by_step_id
            and by_step_id[dep].call_role == "preview"
            and by_step_id[dep].tool_contract_id == f"{write.tool_contract_id}.preview"
        ]
        if len(previews) == 1:
            pairs.append((write, previews[0]))
    return pairs


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def _deadline(handoff: OnlineHandoff) -> datetime | None:
    if handoff.status == "PENDING":
        return handoff.expires_at
    if handoff.status == "BOUND":
        return handoff.preview_expires_at
    return None


def _is_past(handoff: OnlineHandoff, now: datetime) -> bool:
    deadline = _deadline(handoff)
    return deadline is not None and now >= _aware(deadline)


def ensure_relay_handoff(
    session: Session,
    *,
    actor: GovernancePrincipal,
    plan: Plan,
    write_step: PlanStep,
    preview_step: PlanStep,
    may_create: bool,
    now: datetime,
) -> OnlineHandoff | None:
    """Return the step's handoff, creating or renewing it only when safe.

    An expired ``PENDING`` handoff is replaced.  ``BOUND``, ``COMPLETED`` and
    ``CANCELLED`` handoffs are returned untouched.
    """

    latest = session.scalar(
        select(OnlineHandoff)
        .where(
            OnlineHandoff.company_id == plan.company_id,
            OnlineHandoff.step_row_id == write_step.id,
        )
        .order_by(OnlineHandoff.id.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if latest is not None:
        expired_pending = latest.status == "PENDING" and _is_past(latest, now)
        if not may_create or not (expired_pending or latest.status == "EXPIRED"):
            return latest
        if expired_pending:
            handoffs.close_handoff(
                session,
                actor=actor,
                handoff_id=latest.handoff_id,
                expired=True,
                now=now,
            )
    if not may_create:
        return None
    return handoffs.create_handoff(
        session,
        actor=actor,
        plan_id=plan.plan_id,
        revision=plan.revision,
        step_id=write_step.step_id,
        preview_step_id=preview_step.step_id,
        object_version=str(write_step.operation_fingerprint),
        now=now,
    )


def project_relay(
    *,
    config: NextcloudRelayConfig,
    step_id: str,
    handoff: OnlineHandoff,
    is_requester: bool,
    link_allowed: bool,
    now: datetime,
) -> dict[str, Any]:
    """Project a handoff; only its requester sees the number and link."""

    expired = _is_past(handoff, now)
    entry: dict[str, Any] = {
        "step_id": step_id,
        "status": "EXPIRED" if expired else handoff.status,
    }
    if not is_requester:
        return entry
    entry["handoff_id"] = handoff.handoff_id
    deadline = _deadline(handoff)
    if deadline is not None:
        entry["expires_at"] = _aware(deadline).isoformat()
    if (
        link_allowed
        and config.enabled
        and config.base_url
        and handoff.status in {"PENDING", "BOUND"}
        and not expired
        and handoff.write_call_id is None
    ):
        entry["url"] = config.base_url.rstrip("/") + _RELAY_PATH + handoff.handoff_id
    return entry
