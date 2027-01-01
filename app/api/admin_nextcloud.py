"""Admin pages for batch onboarding of Nextcloud contracts (Issue #230).

The operator pastes a sanitized ``tools/list``, previews it, registers the
batch and runs technical verification.  There is no publish step here.  A pasted
document is not a trusted upstream observation, so nothing is suspended and no
observed hash is recorded.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from typing import Any, NoReturn
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.admin_auth import get_admin_principal
from app.api.admin_services import (
    _CATALOG_ERROR_MESSAGES,
    _page_context,
    _render,
    _require_identity_manage,
    _unit_of_work,
    get_egress_resolver,
)
from app.api.deps import get_request_id
from app.db.session import get_session
from app.dispatch.catalog.egress import EgressResolver
from app.dispatch.catalog.errors import CatalogError
from app.dispatch.catalog.nextcloud_onboarding import (
    NextcloudBatchError,
    NextcloudBatchPlan,
    apply_nextcloud_batch,
    preview_nextcloud_batch,
    sanitize_nextcloud_snapshot,
    stored_nextcloud_service_declaration,
    verify_nextcloud_batch,
)
from app.identity.authorization import Principal
from app.security.approval.store import OneTimeStore, OneTimeStoreFull

__all__ = ["router"]

router = APIRouter(tags=["admin-nextcloud"])

_URL = "/services/onboard/nextcloud"
_DEFAULT_SERVICE_KEY = "nextcloud_mcp"
#: Starlette limits one form field to 1 MiB.
_MAX_SNAPSHOT_BYTES = 900_000
_CSRF_TTL_SECONDS = 1800
#: Process-local.  A multi-process deployment needs sticky sessions.
_csrf_store = OneTimeStore()

_SECRET_TEXT = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+"
    r"|[a-z][a-z0-9+.-]*://[^/\s\"]+@",
    re.IGNORECASE,
)
_SECRET_KEY = re.compile(
    r"pass(word|wd)|secret|token|api_?key|authorization|cookie", re.IGNORECASE
)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")

_MESSAGES: dict[str, str] = {
    "csrf_invalid": "页面已过期或已提交过，请重新打开接入页面。",
    "csrf_busy": "待处理的页面过多，请稍后重试。",
    "source_unconfirmed": "请先勾选清单来源确认。",
    "snapshot_too_large": "清单超过大小上限。",
    "snapshot_not_json": "清单不是有效的 JSON。",
    "snapshot_sensitive": "清单中疑似含有凭据、网址或邮箱，请脱敏后重新粘贴。",
    "snapshot_invalid": "清单结构不符合要求，顶层只能有 upstream_version 和 tools。",
    "snapshot_duplicate_tool": "清单中有重名工具。",
    "endpoint_required": "首次接入请填写服务端点。",
    "endpoint_invalid": "服务端点须是 https 地址，且不含账号、参数和片段。",
    "network_invalid": "内网网段无效或范围过大。",
    "plan_stale": "清单或目录状态已变化，请重新预览。",
    "permission_denied": "当前账号无权执行批量接入。",
    "upstream_version_mismatch": "清单中的上游版本与 Hub 支持的版本不一致。",
    "unmapped_tools": "清单含有 Hub 没有映射的工具。",
    "service_unavailable": "当前组织无法使用这个 service_key。",
    "service_suspended": "该服务已停用，请先走恢复流程。",
    "service_removed": "该服务已退役。",
    "service_mismatch": "端点或服务声明与已登记内容不一致。",
    "service_driver_unsupported": "该服务使用的驱动不支持批量接入。",
    "service_required": "请先批量登记。",
    "read_only_mismatch": "读工具没有只读标记。",
    "unexpected_confirm": "读工具带有 confirm 参数。",
    "confirm_missing": "写工具缺少 confirm 参数。",
    "unsupported_schema": "参数结构含 Hub 无法保存的约束。",
    "egress_policy_invalid": "出站访问配置无效。",
    "data_conflict": "目录被并发修改，请重新预览。",
}
_STATUS_LABELS: dict[str, str] = {
    "create": "将登记",
    "unchanged": "已登记且一致",
    "drift": "与已登记契约不一致",
    "blocked": "无法生成契约",
    "suspended": "已停用",
    "removed": "已退役",
}


class _Refused(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _refuse(code: str) -> NoReturn:
    raise _Refused(code)


def _message(code: str) -> str:
    return _MESSAGES.get(code) or _CATALOG_ERROR_MESSAGES.get(
        code, f"操作被拒绝（{code}）。"
    )


def _looks_sensitive(document: Any, *, retained: bool) -> bool:
    """Catch common secret shapes.  ``retained`` also refuses URLs and emails."""

    pending: list[tuple[str, Any]] = [("", document)]
    while pending:
        key, value = pending.pop()
        if isinstance(value, Mapping):
            for name, child in value.items():
                pending.append(("", name))
                pending.append((str(name), child))
        elif isinstance(value, list):
            pending.extend((key, child) for child in value)
        elif isinstance(value, str):
            if _SECRET_TEXT.search(value) or (value and _SECRET_KEY.search(key)):
                return True
            if retained and (
                _EMAIL.search(value) or ("://" in value and key != "$schema")
            ):
                return True
    return False


def _reject_constant(_: str) -> NoReturn:
    raise ValueError("constant")


def _parse_snapshot(text: str) -> dict[str, Any]:
    if len(text.encode("utf-8")) > _MAX_SNAPSHOT_BYTES:
        _refuse("snapshot_too_large")
    try:
        document = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        _refuse("snapshot_not_json")
    if _looks_sensitive(document, retained=False):
        _refuse("snapshot_sensitive")
    sanitized = sanitize_nextcloud_snapshot(document)
    if _looks_sensitive(sanitized, retained=True):
        _refuse("snapshot_sensitive")
    return sanitized


def _internal_network(text: str) -> str:
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        _refuse("network_invalid")
    if (
        network.prefixlen < (24 if network.version == 4 else 64)
        or network.is_loopback
        or network.is_link_local
        or network.is_multicast
        or network.is_unspecified
    ):
        _refuse("network_invalid")
    return str(network)


def _service_declaration(
    session: Session, principal: Principal, fields: Mapping[str, str]
) -> dict[str, Any]:
    service_key = fields["service_key"]
    endpoint = fields["endpoint_url"]
    if not endpoint:
        stored = stored_nextcloud_service_declaration(
            session, principal=principal, service_key=service_key
        )
        if stored is None:
            _refuse("endpoint_required")
        return stored
    try:
        parts = urlsplit(endpoint)
        host, port = parts.hostname, parts.port
    except ValueError:
        _refuse("endpoint_invalid")
    if (
        parts.scheme != "https"
        or not host
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
    ):
        _refuse("endpoint_invalid")
    egress: dict[str, Any] = {"allowed_hosts": [host], "allow_redirects": False}
    if port is not None:
        egress["allowed_ports"] = [port]
    if fields["internal_network"]:
        egress["allowed_networks"] = [_internal_network(fields["internal_network"])]
    return {
        "service_key": service_key,
        "name": "Nextcloud",
        "transport_protocol": "mcp_streamable_http",
        "driver_kind": "mcp_streamable_http",
        "auth_mode": "oauth2_authorization_code",
        "endpoint_url": endpoint,
        "egress_policy": egress,
    }


def _issue(principal: Principal, step: str, plan_hash: str = "") -> str:
    return _csrf_store.issue(
        (principal.employee_id, principal.company_id, step, plan_hash),
        ttl_seconds=_CSRF_TTL_SECONDS,
    )


def _consume(token: str, principal: Principal, step: str, plan_hash: str) -> None:
    expected = (principal.employee_id, principal.company_id, step, plan_hash)
    if _csrf_store.consume(token) != expected:
        _refuse("csrf_invalid")


def _page(
    session: Session,
    principal: Principal,
    *,
    status_code: int = 200,
    plan: NextcloudBatchPlan | None = None,
    fields: Mapping[str, str] | None = None,
    error: str | None = None,
    notice: str | None = None,
) -> HTMLResponse:
    context: dict[str, object] = {
        **_page_context(session, principal, title="接入 Nextcloud"),
        "error": None if error is None else _message(error),
        "notice": notice,
        "plan": plan,
        "fields": fields or {"service_key": _DEFAULT_SERVICE_KEY},
        "message": _message,
        "status_labels": _STATUS_LABELS,
    }
    try:
        if plan is None:
            context["preview_token"] = _issue(principal, "preview")
        elif not plan.blockers:
            context["register_token"] = _issue(principal, "register", plan.plan_hash)
            context["verify_token"] = _issue(principal, "verify", plan.plan_hash)
    except OneTimeStoreFull:
        status_code = 503
        context["error"] = _message("csrf_busy")
    if plan is not None:
        counts = {status: 0 for status in _STATUS_LABELS}
        for item in plan.items:
            counts[item.status] += 1
        context["counts"] = counts
        context["rejected"] = [
            item for item in plan.items if item.status not in {"create", "unchanged"}
        ]
        context["published_mismatch"] = [i for i in plan.items if i.suspend]
        context["name_conflicts"] = [i for i in plan.items if i.hub_name_in_use]
    return _render("nextcloud_onboarding.html", status_code=status_code, **context)


def _handle(
    session: Session,
    principal: Principal,
    *,
    step: str,
    csrf_token: str,
    plan_hash: str,
    source_confirmed: str,
    snapshot_text: str,
    fields: dict[str, str],
    resolver: EgressResolver | None,
    request_id: str | None,
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        attempted_action=f"nextcloud.batch_{step}",
        request_id=request_id,
    )
    notice = None
    try:
        _consume(csrf_token, principal, step, plan_hash)
        if source_confirmed != "yes":
            _refuse("source_unconfirmed")
        snapshot = _parse_snapshot(snapshot_text)
        fields = {key: value.strip() for key, value in fields.items()}
        arguments: dict[str, Any] = {
            "principal": principal,
            "snapshot": snapshot,
            "service_declaration": _service_declaration(session, principal, fields),
            "resolver": resolver,
        }
        if step == "register":
            with _unit_of_work(session):
                applied = apply_nextcloud_batch(
                    session,
                    expected_plan_hash=plan_hash,
                    suspend_drift=False,
                    **arguments,
                )
            created = sum(item.status == "create" for item in applied.items)
            notice = f"已登记 {created} 项契约。尚未校验，也未发布。"
        elif step == "verify":
            with _unit_of_work(session):
                verified = verify_nextcloud_batch(
                    session, expected_plan_hash=plan_hash, **arguments
                )
            notice = f"已校验 {verified} 项能力。尚未发布。"
        plan = preview_nextcloud_batch(session, **arguments)
    except (_Refused, NextcloudBatchError, CatalogError, IntegrityError) as exc:
        session.rollback()
        code = getattr(exc, "code", None)
        if isinstance(exc, IntegrityError):
            code = "data_conflict"
        status_code = {"csrf_invalid": 403, "plan_stale": 409, "data_conflict": 409}
        # Submitted values are never echoed after a refusal.
        return _page(
            session, principal, status_code=status_code.get(code, 422), error=code
        )
    fields["snapshot"] = json.dumps(
        snapshot, ensure_ascii=False, separators=(",", ":")
    )
    return _page(session, principal, plan=plan, fields=fields, notice=notice)


@router.get(_URL, response_class=HTMLResponse)
def nextcloud_onboarding_form(
    principal: Principal = Depends(get_admin_principal),
    session: Session = Depends(get_session),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    _require_identity_manage(
        session,
        principal,
        attempted_action="nextcloud.batch_form",
        request_id=request_id,
    )
    return _page(session, principal)


@router.post(_URL + "/{step}", response_class=HTMLResponse)
def nextcloud_onboarding_step(
    step: str,
    csrf_token: str = Form(""),
    plan_hash: str = Form(""),
    source_confirmed: str = Form(""),
    snapshot: str = Form(""),
    service_key: str = Form(_DEFAULT_SERVICE_KEY),
    endpoint_url: str = Form(""),
    internal_network: str = Form(""),
    principal: Principal = Depends(get_admin_principal),
    session: Session = Depends(get_session),
    resolver: EgressResolver | None = Depends(get_egress_resolver),
    request_id: str | None = Depends(get_request_id),
) -> HTMLResponse:
    if step not in {"preview", "register", "verify"}:
        raise HTTPException(status_code=404)
    return _handle(
        session,
        principal,
        step=step,
        csrf_token=csrf_token,
        plan_hash="" if step == "preview" else plan_hash,
        source_confirmed=source_confirmed,
        snapshot_text=snapshot,
        fields={
            "service_key": service_key,
            "endpoint_url": endpoint_url,
            "internal_network": internal_network,
        },
        resolver=resolver,
        request_id=request_id,
    )
