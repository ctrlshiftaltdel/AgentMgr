"""Hub-side helpers for Nextcloud online relay requests (#171, A-Web).

The Hub never executes an online Nextcloud tool and never sees a Nextcloud
credential.  It freezes a static preview + write plan, creates the P4-3
``OnlineHandoff`` and hands the requester a link to the isolated B2 relay.
The link is built only from injected configuration, never from request data.

The switch is off by default.
"""

from __future__ import annotations

import math
import os
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session, object_session

from app.dispatch.catalog.models import DispatchService
from app.governance.nextcloud_arguments import SAFE_PATTERNS, schema_types
from app.governance.principal import GovernancePrincipal
from app.plans import handoffs
from app.plans.dag import PlanStepSpec
from app.plans.models import HubRequest, OnlineHandoff, Plan, PlanStep
from app.plans.proposals import NormalizedProposalStep
from app.tasks.errors import TaskError
from app.tasks.models import Task

__all__ = [
    "NextcloudRelayConfig",
    "complete_relay_request",
    "configure_nextcloud_relay",
    "ensure_relay_handoff",
    "find_forbidden_relay_key",
    "is_explicit_empty",
    "find_relay_steps",
    "find_schema_violation",
    "get_nextcloud_relay_config",
    "is_online_nextcloud_capability",
    "project_relay",
    "static_relay_steps",
    "unsupported_online_plan",
]

_ENABLED_ENV = "AJAIMGR_HUB_NEXTCLOUD_RELAY_ENABLED"
_BASE_URL_ENV = "AJAIMGR_HUB_NEXTCLOUD_RELAY_BASE_URL"
_READ_ENABLED_ENV = "AJAIMGR_HUB_NEXTCLOUD_READ_RELAY_ENABLED"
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
    #: One-time reads (#229) additionally require this second switch.
    read_enabled: bool = False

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
    read_enabled = os.environ.get(_READ_ENABLED_ENV, "").strip().lower() in {
        "1",
        "true",
    }
    try:
        return NextcloudRelayConfig(
            enabled=enabled,
            read_enabled=read_enabled,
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


_JSON_TYPES: dict[str, tuple[type, ...]] = {
    "object": (Mapping,),
    "array": (list, tuple),
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "null": (type(None),),
}


def is_explicit_empty(value: Any, schema: Any) -> bool:
    """Whether a null or blank argument is a value the contract declares.

    Such a value is sent as it stands instead of being asked for.  A blank
    string counts only when the schema lists it in ``enum``.
    """

    if value is None:
        return "null" in (schema_types(schema) or ())
    if isinstance(value, str) and not value.strip():
        return value in (schema.get("enum") or ()) if schema_types(schema) else False
    return False


def _equality_key(value: Any) -> Any:
    """JSON Schema equality: ``1 == 1.0``, but ``true`` differs from ``1``."""

    if isinstance(value, bool):
        return ("boolean", value)
    if isinstance(value, Mapping):
        return (
            "object",
            frozenset((key, _equality_key(item)) for key, item in value.items()),
        )
    if isinstance(value, (list, tuple)):
        return ("array", tuple(_equality_key(item) for item in value))
    return ("scalar", value)


def find_schema_violation(value: Any, schema: Any, *, path: str = "payload") -> str | None:
    """Return why ``value`` violates a catalog ``input_schema``, else ``None``.

    Covers the keyword subset the catalog accepts at registration; ``format``
    stays an annotation.  A missing or unknown schema is refused.  Messages name
    the field and never repeat its value.
    """

    types = schema_types(schema)
    if types is None:
        return f"{path} has no usable schema"
    # Sorted so that "integer" is tried before "number".
    kind = next(
        (
            name
            for name in sorted(types)
            if isinstance(value, _JSON_TYPES[name])
            and (name == "boolean" or not isinstance(value, bool))
        ),
        None,
    )
    if kind is None:
        return f"{path} must be of type {' or '.join(types)}"
    if isinstance(value, float) and not math.isfinite(value):
        return f"{path} must be finite"
    if "enum" in schema and not any(
        type(value) is type(option) and value == option for option in schema["enum"]
    ):
        return f"{path} is not one of the allowed values"
    if kind in {"integer", "number"}:
        if "minimum" in schema and value < schema["minimum"]:
            return f"{path} is below the minimum"
        if "maximum" in schema and value > schema["maximum"]:
            return f"{path} is above the maximum"
    elif kind == "string":
        if "minLength" in schema and len(value) < schema["minLength"]:
            return f"{path} is too short"
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            return f"{path} is too long"
        if "pattern" in schema:
            pattern = SAFE_PATTERNS.get(schema["pattern"])
            if pattern is None or pattern.fullmatch(value) is None:
                return f"{path} does not match the required format"
    elif kind == "array":
        if "minItems" in schema and len(value) < schema["minItems"]:
            return f"{path} has too few items"
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            return f"{path} has too many items"
        for index, item in enumerate(value if "items" in schema else ()):
            reason = find_schema_violation(
                item, schema["items"], path=f"{path}[{index}]"
            )
            if reason is not None:
                return reason
        if schema.get("uniqueItems") and len(
            {_equality_key(item) for item in value}
        ) != len(value):
            return f"{path} has duplicate items"
    elif kind == "object":
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            return f"{path} has too few fields"
        for name in schema.get("required", ()):
            if name not in value:
                return f"{path}.{name} is required"
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for name, item in value.items():
            child = properties.get(name)
            if child is None:
                if additional is True:
                    continue
                if additional is False:
                    return f"{path} has a field that is not allowed"
                child = additional
            reason = find_schema_violation(item, child, path=f"{path}.{name}")
            if reason is not None:
                return reason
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


def unsupported_online_plan(
    specs: Sequence[PlanStepSpec], online_step_ids: Collection[str]
) -> str | None:
    """Explain why a plan with online steps could never finish, else ``None``.

    Only independent ``preview -> write`` pairs are supported: nothing else
    dispatches an online step or completes the request.
    """

    if any(spec.step_id not in online_step_ids for spec in specs):
        return "online Nextcloud steps cannot be combined with other steps"
    by_id = {spec.step_id: spec for spec in specs}
    paired: set[str] = set()
    targets: list[tuple[str, str, str | None]] = []
    for write in specs:
        if write.call_role != "primary_write":
            continue
        preview = (
            by_id.get(write.depends_on[0]) if len(write.depends_on) == 1 else None
        )
        if (
            preview is None
            or preview.step_id in paired
            or preview.call_role != "preview"
            or preview.depends_on
            or preview.service_key != write.service_key
            or preview.tool_contract_id != f"{write.tool_contract_id}.preview"
            or dict(preview.argument_template) != dict(write.argument_template)
        ):
            return "each online write must depend only on its own matching preview"
        if find_forbidden_relay_key(write.argument_template) is not None:
            return "online step arguments must not include control or link keys"
        target = (write.service_key, write.action_id, write.operation_fingerprint)
        if target in targets:
            return "the same online write appears more than once"
        targets.append(target)
        paired.update((preview.step_id, write.step_id))
    if paired != set(by_id):
        return "online reads, readbacks and unpaired previews are not supported"
    return None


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
    """Return when an unsent handoff stops being usable."""
    if handoff.status == "PENDING":
        return handoff.expires_at
    if handoff.status == "BOUND":
        session = object_session(handoff)
        if session is None or handoff.preview_expires_at is None:
            return handoff.preview_expires_at
        return handoffs.bound_send_deadline(session, handoff=handoff)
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

    An expired ``PENDING`` handoff is replaced.  An expired ``BOUND`` one is
    replaced only if ``release_stale_handoff`` accepts it, which requires a
    waiting, never-sent write.  ``COMPLETED`` and ``CANCELLED`` handoffs are
    returned untouched.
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
        if not may_create:
            return latest
        if latest.status == "PENDING" and _is_past(latest, now):
            handoffs.close_handoff(
                session,
                actor=actor,
                handoff_id=latest.handoff_id,
                expired=True,
                now=now,
            )
        elif (
            latest.status == "BOUND"
            and latest.write_call_id is None
            and _is_past(latest, now)
        ):
            try:
                with session.begin_nested():
                    handoffs.release_stale_handoff(
                        session,
                        actor=actor,
                        handoff_id=latest.handoff_id,
                        now=now,
                    )
            except TaskError:
                return latest
        elif latest.status != "EXPIRED":
            return latest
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


def complete_relay_request(
    session: Session, *, handoff_id: str, now: datetime | None = None
) -> bool:
    """Advance the Hub request once every relay of its plan has completed.

    Callback for the B2 relay.  Call it after the settle transaction has
    committed, in a new transaction, and commit.  It is idempotent, never
    sends anything and returns whether the request is completed.
    """

    handoff = session.scalar(
        select(OnlineHandoff)
        .where(OnlineHandoff.handoff_id == handoff_id)
        .execution_options(populate_existing=True)
    )
    if handoff is None or handoff.status != "COMPLETED":
        return False
    # Lock the request first so that sibling callbacks serialize.
    request = session.scalar(
        select(HubRequest)
        .where(
            HubRequest.id == handoff.request_id,
            HubRequest.company_id == handoff.company_id,
        )
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    if request is None or "nextcloud_relay" not in (request.normalized_input or {}):
        return False
    if request.status == "completed":
        return True
    if request.status != "in_progress":
        return False
    plan = session.get(Plan, handoff.plan_row_id, populate_existing=True)
    if plan is None or plan.revision_state != "active":
        return False
    step_ids = session.scalars(
        select(PlanStep.id).where(PlanStep.plan_row_id == plan.id)
    ).all()
    pairs = find_relay_steps(session, plan=plan)
    if not pairs or len(step_ids) != 2 * len(pairs):
        return False
    for write, _preview in pairs:
        status = session.scalar(
            select(OnlineHandoff.status)
            .where(OnlineHandoff.step_row_id == write.id)
            .order_by(OnlineHandoff.id.desc())
            .limit(1)
        )
        if status != "COMPLETED":
            return False
    request.status = "completed"
    request.updated_at = now or datetime.now(UTC)
    session.flush()
    return True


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

    session = object_session(handoff)
    if (
        handoff.status == "BOUND"
        and session is not None
        and handoffs.is_unwritten_plan_change(session, handoff)
    ):
        failed: dict[str, Any] = {
            "step_id": step_id,
            "status": "FAILED",
            "reason_code": "upstream_plan_changed",
            # Stays BOUND and blocking until an authorized reconciliation.
            "reconciliation_required": True,
        }
        if is_requester:
            failed["handoff_id"] = handoff.handoff_id
        return failed
    # A write that ended unsent is final: no deadline or link applies to it.
    closed_state = None
    if (
        handoff.status == "BOUND"
        and handoff.write_call_id is None
        and session is not None
    ):
        closed_state = session.scalar(
            select(Task.state).where(
                Task.task_id == handoff.task_id,
                Task.company_id == handoff.company_id,
                Task.state.in_(("denied", "cancelled", "timed_out")),
            )
        )
    if closed_state is not None:
        closed: dict[str, Any] = {
            "step_id": step_id,
            "status": closed_state.upper(),
            "reason_code": f"write_task_{closed_state}",
        }
        if is_requester:
            closed["handoff_id"] = handoff.handoff_id
        return closed
    # A registered write may have reached the upstream: no deadline ends it.
    sent = handoff.status == "BOUND" and handoff.write_call_id is not None
    expired = not sent and _is_past(handoff, now)
    status = "EXPIRED" if expired else handoff.status
    entry: dict[str, Any] = {
        "step_id": step_id,
        "status": "RECONCILING" if sent else status,
    }
    if not is_requester:
        return entry
    entry["handoff_id"] = handoff.handoff_id
    deadline = None if sent else _deadline(handoff)
    if deadline is not None:
        # The database returns the session time zone; always publish UTC.
        entry["expires_at"] = _aware(deadline).astimezone(UTC).isoformat()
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
