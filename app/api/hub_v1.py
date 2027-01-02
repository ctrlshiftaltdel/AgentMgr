"""Independent Hub ``/api/v1/`` REST router (Issue #170 / P1H-3 / ADR-012).

Exposes ONLY Hub discovery, request submission/query/input/cancel, and task
query/result/cancel/execute endpoints authenticated strictly with Hub Opaque
Tokens (:func:`app.api.hub_auth.authenticate_hub_token`).

Request endpoints delegate to the unified P4-4 request entrypoints in
:mod:`app.api.hub_service` (which forward to the shared request core):
structured single-step submissions keep the
existing response shape, static-DAG `plan` proposals are coordinated by the
core, and `POST /api/v1/requests/{request_id}/input` answers pending
`ClarificationQuestion`s (plan-level routing and task-level T11 advancement
happen inside the core; this surface never exposes /confirm or /approve).

Hard boundary:
* NEVER exposes ``/confirm`` or ``/approve`` endpoints.  Human confirmation and
  independent approval MUST occur exclusively via ``/decisions/...``.
* NEVER mounts or proxies B1 (``/governance/``, ``/claims/``) or B2
  (``/apps/mcp/``) routes.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from datetime import UTC, datetime
from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

if TYPE_CHECKING:
    from app.analyzer import Analyzer

from app.api.errors import ApiError, AuthError, ForbiddenError
from app.api.hub_auth import (
    HubActor,
    _record_hub_auth_rejection,
    _server_request_id,
    authenticate_hub_token,
    find_forged_identity_headers,
    has_duplicate_authorization_headers,
    has_required_scopes,
)
from app.api.hub_mcp import _reverify_hub_actor
from app.api.hub_service import (
    cancel_hub_task,
    execute_hub_task,
    get_hub_task,
    get_hub_task_result,
    cancel_request,
    get_request,
    provide_input,
    submit_request,
    list_hub_services,
    list_hub_tasks,
    search_hub_capabilities,
)
from app.audit.service import record_event
from app.db.models.organization import Company, Employee
from app.db.session import SessionLocal
from app.dispatch.registry import ConnectorRegistry
from app.identity.hub_tokens import AUDIENCE_HUB
from app.identity.models import EmployeeChannelBinding
from app.plans import upstream_connections as uc

__all__ = ["build_hub_v1_router"]


class SubmitHubRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(..., min_length=1, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    hub_tool_name: str | None = Field(default=None, max_length=128)
    tool_contract_id: str | None = Field(default=None, max_length=128)
    tool_contract_version: str | None = Field(default=None, max_length=64)
    summary: str | None = Field(default=None, max_length=500)
    operation_key: str | None = Field(default=None, max_length=255)
    natural_id: str | None = Field(default=None, max_length=255)
    plan: dict[str, Any] | None = Field(default=None)

    text: str | None = Field(default=None, min_length=1, max_length=2000)
    fields: dict[str, Any] | None = Field(default=None)

    @model_validator(mode="after")
    def _text_is_exclusive_with_structured(self) -> "SubmitHubRequestBody":
        structured_in_use: list[str] = []
        if self.text is not None:
            if self.payload:
                structured_in_use.append("payload")
            for key in (
                "summary",
                "hub_tool_name",
                "tool_contract_id",
                "tool_contract_version",
                "operation_key",
                "natural_id",
                "plan",
            ):
                if getattr(self, key) is not None:
                    structured_in_use.append(key)
            if structured_in_use:
                raise ValueError(
                    "text is mutually exclusive with structured fields: "
                    + ", ".join(structured_in_use)
                )
        elif self.fields is not None:
            raise ValueError("fields requires text")
        return self


class ProvideHubRequestInputBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question_id: str = Field(..., min_length=1, max_length=128)
    plan_revision: int = Field(..., ge=1)
    answers: dict[str, Any] = Field(default_factory=dict)


class CancelHubRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TaskActionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_revision: int | None = Field(default=None, ge=0)


def _auth(
    session: Session,
    request: Request,
    *,
    required_scopes: tuple[str, ...],
) -> HubActor:
    raw_headers = request.scope.get("headers") or ()
    request_id = _server_request_id(request.scope)
    forged = find_forged_identity_headers(raw_headers)
    if forged:
        _record_hub_auth_rejection(
            session,
            reason="forged_identity_header",
            request_id=request_id,
            details={"headers": list(forged)},
        )
        raise AuthError()
    if has_duplicate_authorization_headers(raw_headers):
        _record_hub_auth_rejection(
            session,
            reason="duplicate_authorization_header",
            request_id=request_id,
        )
        raise AuthError()
    existing = getattr(request.state, "hub_actor", None)
    if isinstance(existing, HubActor):
        if existing.auth_source.audience != AUDIENCE_HUB:
            _record_hub_auth_rejection(
                session,
                reason="audience_mismatch",
                actor_id=existing.employee_id,
                token_id=existing.auth_source.token_id,
                request_id=request_id,
            )
            raise AuthError()
        if required_scopes and not has_required_scopes(existing.scopes, required_scopes):
            _record_hub_auth_rejection(
                session,
                reason="scope_denied",
                actor_id=existing.employee_id,
                token_id=existing.auth_source.token_id,
                request_id=request_id,
                details={"required_scopes": sorted(set(required_scopes))},
            )
            raise ForbiddenError()
        return existing
    return authenticate_hub_token(
        session,
        authorization=request.headers.get("authorization"),
        headers=raw_headers,
        required_scopes=required_scopes,
        request_id=request_id,
    )


def build_hub_v1_router(
    *,
    session_factory: Callable[[], Session] = SessionLocal,
    registry: ConnectorRegistry | None = None,
    analyzer: Analyzer | None = None,
) -> APIRouter:
    """Create the ``/api/v1`` router for the independent Hub."""

    router = APIRouter(prefix="/api/v1", tags=["hub-v1"])

    @router.get("/services")
    def get_services(request: Request) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.read",))
            return list_hub_services(session, actor=actor, registry=registry)
        finally:
            session.close()

    @router.get("/capabilities")
    def get_capabilities(
        request: Request,
        query: str | None = Query(default=None, max_length=128),
        service_key: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=50, ge=1, le=100),
        cursor: str | None = Query(default=None, max_length=1024),
    ) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.read",))
            return search_hub_capabilities(
                session,
                actor=actor,
                query=query,
                service_key=service_key,
                limit=limit,
                cursor=cursor,
                registry=registry,
            )
        finally:
            session.close()

    @router.post("/requests")
    def post_request(
        request: Request,
        body: SubmitHubRequestBody,
    ) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=())
            result = submit_request(
                session,
                actor=actor,
                body=_submit_body_dict(body),
                source="hub_api",
                registry=registry,
                analyzer=analyzer,
            )
            session.commit()
            return result
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @router.get("/requests/{request_id}")
    def get_request_detail(request: Request, request_id: str) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.read",))
            return get_request(session, actor=actor, request_id=request_id)
        finally:
            session.close()

    @router.post("/requests/{request_id}/input")
    def post_request_input(
        request: Request,
        request_id: str,
        body: ProvideHubRequestInputBody,
    ) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.write",))
            result = provide_input(
                session,
                actor=actor,
                request_id=request_id,
                body=body.model_dump(),
                registry=registry,
            )
            session.commit()
            return result
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @router.post("/requests/{request_id}/cancel")
    def post_cancel_request(
        request: Request,
        request_id: str,
        body: CancelHubRequestBody | None = None,
    ) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.write",))
            result = cancel_request(
                session,
                actor=actor,
                request_id=request_id,
            )
            session.commit()
            return result
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @router.get("/tasks")
    def get_tasks(
        request: Request,
        state: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=50, ge=1, le=100),
    ) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.read",))
            return list_hub_tasks(session, actor=actor, state=state, limit=limit)
        finally:
            session.close()

    @router.get("/tasks/{task_id}")
    def get_task_detail(request: Request, task_id: str) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.read",))
            return get_hub_task(session, actor=actor, task_id=task_id)
        finally:
            session.close()

    @router.get("/tasks/{task_id}/result")
    def get_task_result(request: Request, task_id: str) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.read",))
            return get_hub_task_result(session, actor=actor, task_id=task_id)
        finally:
            session.close()

    @router.post("/tasks/{task_id}/cancel")
    def post_cancel_task(
        request: Request,
        task_id: str,
        body: TaskActionBody | None = None,
    ) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=("hub.write",))
            result = cancel_hub_task(
                session,
                actor=actor,
                task_id=task_id,
                expected_revision=body.expected_revision if body is not None else None,
            )
            session.commit()
            return result
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @router.post("/tasks/{task_id}/execute")
    def post_execute_task(
        request: Request,
        task_id: str,
        body: TaskActionBody | None = None,
    ) -> dict[str, Any]:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=())
            result = execute_hub_task(
                session,
                actor=actor,
                task_id=task_id,
                expected_revision=body.expected_revision if body is not None else None,
                registry=registry,
            )
            session.commit()
            return result
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @router.post("/connections/{service_key}/revoke")
    def post_revoke_connection(
        request: Request,
        service_key: str,
    ) -> JSONResponse:
        session = session_factory()
        try:
            actor = _auth(session, request, required_scopes=())
            if actor.auth_source.source_kind != "hub_token":
                raise AuthError()
            if not bool(actor.scopes & {"hub.read", "hub.write"}):
                raise ForbiddenError()
            if service_key != uc.NEXTCLOUD_SERVICE_KEY:
                raise ApiError(404, "not_found", "unsupported service")
            _perms, live_scopes = _reverify_hub_actor(session, actor)
            if not bool(live_scopes & {"hub.read", "hub.write"}):
                raise ForbiddenError()
            company_id = actor.company_id
            assert company_id is not None
            # 8-level global lock order: Company -> Employee -> Binding -> Connection.
            company = session.scalar(
                select(Company)
                .where(Company.id == company_id)
                .with_for_update(read=True, key_share=True)
                .execution_options(populate_existing=True)
            )
            employee = session.scalar(
                select(Employee)
                .where(
                    Employee.id == actor.employee_id,
                    Employee.company_id == company_id,
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if (
                company is None
                or company.status != "active"
                or employee is None
                or employee.status != "active"
            ):
                raise ForbiddenError()
            session.scalars(
                select(EmployeeChannelBinding.id)
                .where(
                    EmployeeChannelBinding.employee_id == actor.employee_id,
                    EmployeeChannelBinding.channel_type == uc.NEXTCLOUD_SERVICE_KEY,
                )
                .order_by(EmployeeChannelBinding.id)
                .with_for_update()
            ).all()
            revoked_count = uc.revoke_live_connections_for_subject(
                session,
                company_id=company_id,
                employee_id=actor.employee_id,
                service_key=uc.NEXTCLOUD_SERVICE_KEY,
                reason="user_revoked",
                now=datetime.now(UTC),
            )
            if revoked_count > 0:
                record_event(
                    session,
                    actor_id=actor.employee_id,
                    action="upstream_oauth_revoked",
                    resource_type="upstream_oauth_connection",
                    resource_id=f"{company_id}:{actor.employee_id}:{uc.NEXTCLOUD_SERVICE_KEY}",
                    request_id=_server_request_id(request.scope),
                    details={
                        "service_key": uc.NEXTCLOUD_SERVICE_KEY,
                        "reason": "user_revoked",
                        "revoked_count": revoked_count,
                    },
                )
            session.commit()
            return JSONResponse(
                status_code=200,
                content={
                    "service_key": uc.NEXTCLOUD_SERVICE_KEY,
                    "status": "revoked",
                    "revoked_count": revoked_count,
                },
                headers={
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                },
            )
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    return router


def _submit_body_dict(body: SubmitHubRequestBody) -> dict[str, Any]:
    body_dict = body.model_dump(exclude_none=True)
    if body_dict.get("text") is not None and not body_dict.get("payload"):
        body_dict.pop("payload", None)
    return body_dict
