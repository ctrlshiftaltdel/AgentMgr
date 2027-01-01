"""Admin application for an isolated test deployment only (Issue #241).

It adds one page that publishes the first ``polset_nextcloud`` version of the
administrator's company.  The production entry points never import this module.
It lives with the Nextcloud composition factories because core layers must not
import the Nextcloud policy module.
Run ``sandbox_admin_asgi_app`` only against an isolated sandbox, with a single
worker because CSRF tokens live in process memory.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.admin_auth import get_admin_principal
from app.api.admin_services import (
    _message_page,
    _page_context,
    _render,
    _require_identity_manage,
    _unit_of_work,
)
from app.api.app import create_app
from app.api.deps import get_request_id
from app.api.entry_security import EntrySecurityConfig, load_entry_security_config
from app.db.session import get_session
from app.governance.errors import GovernanceError
from app.governance.nextcloud_policy import (
    NEXTCLOUD_POLICY_SET_ID,
    initial_policy_document,
    publish_initial_policy,
)
from app.governance.policies import content_hash, list_versions
from app.governance.principal import resolve_employee_principal
from app.identity.authorization import Principal
from app.security.approval.store import OneTimeStore, OneTimeStoreFull

__all__ = ["create_sandbox_admin_app", "sandbox_admin_asgi_app"]

_PATH = "/governance/nextcloud/initial-policy"
_VERSION = "2.0.0"
_CSRF_STEP = "nextcloud_initial_policy"
_CSRF_TTL_SECONDS = 600


class _AlreadyInitialized(Exception):
    """Another Nextcloud policy version exists; the transaction must roll back."""


def _version_count(session: Session, company_id: int) -> int:
    return len(
        list_versions(session, NEXTCLOUD_POLICY_SET_ID, company_id=company_id)
    )


def _refusal(
    session: Session,
    principal: Principal,
    status_code: int,
    detail: str,
) -> HTMLResponse:
    return _message_page(
        session,
        principal,
        status_code=status_code,
        title="首次启用 Nextcloud 规则",
        heading="未发布任何规则",
        detail=detail,
        back_url=f"/admin{_PATH}",
        back_label="返回规则页面",
    )


def _same_origin(request: Request, config: EntrySecurityConfig) -> bool:
    """Require one allowlisted Origin naming the same host as the request."""

    origins = request.headers.getlist("origin")
    return (
        len(origins) == 1
        and config.origin_allowed(origins[0])
        and urlsplit(origins[0]).netloc.lower()
        == request.headers.get("host", "").strip().lower()
    )


def _build_router(config: EntrySecurityConfig) -> APIRouter:
    router = APIRouter(prefix="/admin", tags=["admin-sandbox"])
    csrf_store = OneTimeStore()

    @router.get(_PATH, response_class=HTMLResponse)
    def initial_policy_form(
        principal: Principal = Depends(get_admin_principal),
        session: Session = Depends(get_session),
        request_id: str | None = Depends(get_request_id),
    ) -> HTMLResponse:
        _require_identity_manage(
            session,
            principal,
            resource_type="governance_policy_version",
            resource_id=NEXTCLOUD_POLICY_SET_ID,
            attempted_action="nextcloud.initial_policy_form",
            request_id=request_id,
        )
        document = initial_policy_document(_VERSION)
        digest = content_hash(document)
        exists = _version_count(session, principal.company_id) > 0
        token = ""
        if not exists:
            try:
                token = csrf_store.issue(
                    (principal.employee_id, principal.company_id, _CSRF_STEP, digest),
                    ttl_seconds=_CSRF_TTL_SECONDS,
                )
            except OneTimeStoreFull:
                return _refusal(session, principal, 503, "待处理的页面过多，请稍后重试。")
        response = _render(
            "nextcloud_initial_policy.html",
            **_page_context(session, principal, title="首次启用 Nextcloud 规则"),
            document=document,
            document_json=json.dumps(document, ensure_ascii=False, indent=2),
            content_hash=digest,
            csrf_token=token,
            exists=exists,
        )
        # Under "no-referrer" browsers send "Origin: null" with the form POST.
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    @router.post(_PATH, response_class=HTMLResponse)
    def initial_policy_publish(
        request: Request,
        csrf_token: str = Form(""),
        submitted_hash: str = Form("", alias="content_hash"),
        confirmed: str = Form(""),
        principal: Principal = Depends(get_admin_principal),
        session: Session = Depends(get_session),
        request_id: str | None = Depends(get_request_id),
    ) -> Response:
        _require_identity_manage(
            session,
            principal,
            resource_type="governance_policy_version",
            resource_id=NEXTCLOUD_POLICY_SET_ID,
            attempted_action="nextcloud.initial_policy_publish",
            request_id=request_id,
        )
        if not _same_origin(request, config):
            return _refusal(session, principal, 403, "请求来源未通过校验。")
        expected = (
            principal.employee_id,
            principal.company_id,
            _CSRF_STEP,
            content_hash(initial_policy_document(_VERSION)),
        )
        if (
            csrf_store.consume(csrf_token) != expected
            or submitted_hash != expected[-1]
        ):
            return _refusal(
                session, principal, 403, "页面已过期或已提交过，请重新打开并核对。"
            )
        if confirmed != "yes":
            return _refusal(session, principal, 422, "请勾选确认后再提交。")
        try:
            with _unit_of_work(session):
                # Serializes this page per company.  Other policy writers do
                # not take this lock, hence the second count after publishing
                # and the table's unique constraints.
                session.execute(
                    text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                    {"key": f"{_CSRF_STEP}:{principal.company_id}"},
                )
                if _version_count(session, principal.company_id):
                    raise _AlreadyInitialized
                publish_initial_policy(
                    session,
                    resolve_employee_principal(
                        session,
                        principal.employee_id,
                        identity_assurance="verified_session",
                    ),
                    version=_VERSION,
                )
                # READ COMMITTED: a version committed by another writer since
                # the first count is visible now.  Undo rather than retire it.
                if _version_count(session, principal.company_id) != 1:
                    raise _AlreadyInitialized
        except _AlreadyInitialized:
            return _refusal(
                session,
                principal,
                409,
                "本公司已有 Nextcloud 策略版本，首次启用不会覆盖它。",
            )
        except GovernanceError as exc:
            return _refusal(
                session, principal, 409, f"发布被系统拒绝（{exc.reason_code}）。"
            )
        except IntegrityError:
            return _refusal(session, principal, 409, "策略版本发生并发修改，请重新核对。")
        return RedirectResponse(
            url="/admin/governance-console?tab=policies&notice=published",
            status_code=303,
        )

    return router


def create_sandbox_admin_app(
    *,
    enable_initial_nextcloud_policy: bool = False,
    security_config: EntrySecurityConfig | None = None,
) -> FastAPI:
    """The B1 application, plus the first-policy page when explicitly enabled."""

    config = security_config or load_entry_security_config("b1")
    app = create_app(security_config=config)
    if enable_initial_nextcloud_policy:
        app.state.initial_nextcloud_policy_enabled = True
        app.include_router(_build_router(config))
    return app


def sandbox_admin_asgi_app() -> FastAPI:
    """Uvicorn ``--factory`` entry; choosing it is the opt-in."""

    return create_sandbox_admin_app(enable_initial_nextcloud_policy=True)
