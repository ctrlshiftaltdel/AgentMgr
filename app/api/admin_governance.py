"""受信治理决策页面的 HTTP 路由（确认 / 审批；Nextcloud 身份核验，方案 B）。

挂载方式：本路由（``prefix="/governance"``）由既有后台路由 ``app.api.admin.router``
（``/admin``）include，因此对外路径为：

* ``GET  /admin/governance/tasks/{task_id}``           受信决策页（需受信会话）
* ``GET  /admin/governance/verify``                    开始 Nextcloud OAuth 核验
* ``GET  /admin/governance/oauth/callback``            上游回调（一次性 state）
* ``POST /admin/governance/tasks/{task_id}/confirm``   提交确认（一次性 POST）
* ``POST /admin/governance/tasks/{task_id}/approve``   提交审批（一次性 POST）

不改 ``app/api/app.py``（与 #112 并行）；不依赖后台 ``get_admin_principal``——
仅凭后台会话既不能查看任务摘要也不能提交决定。所有响应都带
``Cache-Control: no-store`` 与 ``Referrer-Policy: no-referrer``（避免把带
``state`` / 任务号的地址经 Referer 泄漏给上游或第三方）。

业务逻辑全部在 ``app.security.approval.service.TrustedGovernanceService``；本层
只做依赖注入、把结果对象映射成响应，以及固定的模板渲染（Jinja 自动转义）。
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.orm import Session

from app.api.deps import get_request_id
from app.db.session import get_session
from app.security.approval.service import (
    FLOW_COOKIE_NAME,
    HtmlPageResult,
    RedirectPageResult,
    TrustedGovernanceService,
    build_default_governance_service,
)
from app.security.approval.session import TRUSTED_SESSION_COOKIE_NAME

__all__ = ["get_governance_service", "router"]

router = APIRouter(prefix="/governance", tags=["governance"])

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
    trim_blocks=True,
    lstrip_blocks=True,
)

_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def get_governance_service(request: Request) -> TrustedGovernanceService:
    """每个应用实例持有一个受信页面服务（进程级共享适配器与一次性存储）。

    测试可通过 ``app.dependency_overrides[get_governance_service]`` 注入显式
    配置、桩适配器与进程内假令牌端点传输。
    """
    service = getattr(request.app.state, "trusted_governance_service", None)
    if not isinstance(service, TrustedGovernanceService):
        service = build_default_governance_service()
        request.app.state.trusted_governance_service = service
    return service


def _to_response(result: RedirectPageResult | HtmlPageResult) -> Response:
    if isinstance(result, RedirectPageResult):
        response: Response = RedirectResponse(
            url=result.location, status_code=result.status_code
        )
        for op in result.cookies:
            options = dict(op.options)
            options.pop("key", None)
            response.set_cookie(key=op.name, value=op.value, **options)
        for deletion in result.deleted_cookies:
            response.delete_cookie(key=deletion.name, path=deletion.path)
    else:
        html = _env.get_template(result.template).render(**result.context)
        response = HTMLResponse(content=html, status_code=result.status_code)
        for name, value in result.headers.items():
            response.headers[name] = value
    for name, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


def _cookie(request: Request, name: str) -> str | None:
    return request.cookies.get(name)


def _client_addr(request: Request) -> str | None:
    client = request.client
    return client.host if client is not None else None


@router.get("/tasks/{task_id}", response_class=HTMLResponse)
def trusted_decision_page(
    task_id: str,
    request: Request,
    confirmation_id: str | None = None,
    session: Session = Depends(get_session),
    service: TrustedGovernanceService = Depends(get_governance_service),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """受信决策页：无受信会话时只显示核验引导页（不展示任务信息）。"""
    result = service.load_page(
        session,
        task_id=task_id,
        confirmation_id=confirmation_id,
        session_cookie=_cookie(request, TRUSTED_SESSION_COOKIE_NAME),
        request_id=request_id,
    )
    return _to_response(result)


@router.get("/verify")
def start_nextcloud_verification(
    request: Request,
    task_id: str | None = None,
    confirmation_id: str | None = None,
    service: TrustedGovernanceService = Depends(get_governance_service),
) -> Response:
    """生成一次性 ``state`` 与 PKCE（S256）并跳转到上游授权端点。"""
    result = service.start_authorization(
        task_id=task_id, confirmation_id=confirmation_id
    )
    return _to_response(result)


@router.get("/oauth/callback")
async def nextcloud_oauth_callback(
    request: Request,
    session: Session = Depends(get_session),
    service: TrustedGovernanceService = Depends(get_governance_service),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """上游 OAuth 回调：一次性 state 核对、换令牌、一次回验、签发受信会话。"""
    params: Mapping[str, str] = request.query_params
    result = await service.complete_authorization(
        session,
        code=params.get("code"),
        state=params.get("state"),
        error=params.get("error"),
        flow_cookie=_cookie(request, FLOW_COOKIE_NAME),
        client_addr=_client_addr(request),
        forwarded_for=request.headers.get("x-forwarded-for"),
        request_id=request_id,
    )
    return _to_response(result)


@router.post("/tasks/{task_id}/confirm")
def submit_confirmation_decision(
    task_id: str,
    request: Request,
    confirmation_id: str = Form(default=""),
    csrf_token: str = Form(default=""),
    session: Session = Depends(get_session),
    service: TrustedGovernanceService = Depends(get_governance_service),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """提交确认（一次性 POST；服务端调用 ``confirm_task(channel="web")``）。"""
    result = service.submit_confirmation(
        session,
        task_id=task_id,
        confirmation_id=confirmation_id,
        csrf_token=csrf_token,
        session_cookie=_cookie(request, TRUSTED_SESSION_COOKIE_NAME),
        request_id=request_id,
    )
    return _to_response(result)


@router.post("/tasks/{task_id}/approve")
def submit_approval_decision(
    task_id: str,
    request: Request,
    decision: str = Form(default=""),
    csrf_token: str = Form(default=""),
    session: Session = Depends(get_session),
    service: TrustedGovernanceService = Depends(get_governance_service),
    request_id: str | None = Depends(get_request_id),
) -> Response:
    """提交独立审批（一次性 POST；服务端调用 ``record_approval``）。"""
    result = service.submit_approval(
        session,
        task_id=task_id,
        decision=decision,
        csrf_token=csrf_token,
        session_cookie=_cookie(request, TRUSTED_SESSION_COOKIE_NAME),
        request_id=request_id,
    )
    return _to_response(result)
