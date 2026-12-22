"""Issue #110 数据库集成测试：Nextcloud 凭据 → 绑定 → 治理主体。

覆盖（ADR-011 §3.1、Issue #110 验收标准）：

* 成功路径：适配器回验（桩，无真实网络）得到 uid → ``(nextcloud, uid)`` 绑定 →
  ``GovernancePrincipal``，``identity_assurance`` 按凭据类型映射（Bearer →
  ``verified_signed_token``、Basic → ``verified_session``）；
* uid **精确匹配**绑定的 ``external_user_id``（大小写变体一律拒绝，不做归一）；
* 拒绝矩阵：凭据验证失败、未绑定、已解绑、未核验、员工非 active、公司不匹配、
  歧义——对外同一 401（同 code、同静态文案），具体原因只进
  ``channel_identity.rejected`` 审计（身份只记加盐哈希）；
* 成功路径写 ``channel_identity.resolved`` 审计（actor = 已验证员工，uid 只以
  加盐哈希出现）；凭据片段不出现在任何审计字段；
* 回验失败不重试（桩只被调用一次）；去重窗口约束未认证流量的审计写入放大；
* 上游**可用性**失败（超时 / 连接失败 / 上游 503 / 非凭据判定的异常状态）与
  身份拒绝分离：fail closed 为 503 ``service_unavailable``，审计用独立原因码
  ``upstream_unavailable``（同样走去重窗口、不写上游 detail/状态码/凭据）；
  上游 401/403、畸形响应、缺 ``X-User-Id``、协议版本不符等身份/信任类结果
  保持统一 401 + ``verification_failed``；
* 投影阶段治理拒绝（``resolve_employee_principal`` / ``require_active`` 抛出的
  ``GovernanceError``）归入统一 401，审计以已验证 uid 的加盐哈希记原因；
* 缺省适配器（``adapter=None``）在 ``finally`` 中关闭（成功与所有拒绝路径各
  一次）；注入适配器绝不被关闭；
* 配置缺失 → 503 fail closed。

每个测试自行造 company/employee/binding 并在 teardown 清理，不残留数据。审计
事件只能 TRUNCATE（会话级夹具负责），因此拒绝审计行会跨测试留存——每个测试
使用专属 uid，断言按去重键过滤后计数。
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, delete, func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.api.errors import AuthError, ServiceUnavailableError
from app.api.rest import principal as principal_module
from app.api.rest.principal import (
    NEXTCLOUD_CHANNEL_TYPE,
    NEXTCLOUD_RESOLVED_AUDIT_ACTION,
    resolve_actor_from_nextcloud,
)
from app.db.models.organization import Company, Department, Employee
from app.governance.principal import GovernancePrincipal
from app.identity.channel_routing import hash_channel_identity
from app.identity.models import EmployeeChannelBinding
from app.integrations.nextcloud import (
    IdentityVerification,
    NextcloudCredentials,
    NextcloudUpstreamError,
)
from app.audit.models import AuditEvent

REPO_ROOT = Path(__file__).resolve().parents[3]

#: 专用身份哈希盐（合成测试值；channel_routing 优先读 AJAIMGR_IDENTITY_HASH_SALT）。
SALT_ENV = "AJAIMGR_IDENTITY_HASH_SALT"
TEST_SALT = "issue-110-synthetic-salt"

_UNIQUE_CONSTRAINT = "uq_employee_channel_bindings_channel_type"

#: 合成凭据（``synthetic`` 前缀；绝不出现真实值）。
SYNTHETIC_BASIC = "Basic c3ludGhldGljLXVzZXI6c3ludGhldGljLXBhc3N3b3Jk"
SYNTHETIC_BEARER = "Bearer synthetic-access-token"
#: 凭据片段：绝不允许出现在任何审计字段 / 异常文案里。
SECRET_FRAGMENTS = (
    "c3ludGhldGljLXVzZXI6c3ludGhldGljLXBhc3N3b3Jk",
    "synthetic-access-token",
)


def _run(coro):
    """在独立事件循环里跑协程（不依赖 async pytest 插件）。"""
    return asyncio.run(coro)


def _alembic_upgrade() -> None:
    from alembic.config import Config

    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(REPO_ROOT))
    command.upgrade(config, "head")


@pytest.fixture(scope="module", autouse=True)
def _schema(test_db_url: str) -> None:
    _alembic_upgrade()


@pytest.fixture()
def engine(test_db_url: str) -> Iterator[Engine]:
    eng = create_engine(test_db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@dataclass
class Org:
    """公司、其它公司（公司不匹配用）与 active/inactive 员工。"""

    company: Company
    other_company: Company
    active_employee: Employee
    inactive_employee: Employee
    foreign_employee: Employee


@pytest.fixture()
def org(engine: Engine) -> Iterator[Org]:
    with Session(engine, expire_on_commit=False) as session:
        company = Company(name="Issue110 公司")
        other = Company(name="Issue110 他司")
        session.add_all([company, other])
        session.flush()
        department = Department(company_id=company.id, name="Issue110 部")
        session.add(department)
        session.flush()
        active = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no="issue110-active",
            status="active",
        )
        inactive = Employee(
            company_id=company.id,
            department_id=department.id,
            employee_no="issue110-inactive",
            status="inactive",
        )
        foreign = Employee(
            company_id=other.id,
            employee_no="issue110-foreign",
            status="active",
        )
        session.add_all([active, inactive, foreign])
        session.commit()
        built = Org(
            company=company,
            other_company=other,
            active_employee=active,
            inactive_employee=inactive,
            foreign_employee=foreign,
        )
    try:
        yield built
    finally:
        with Session(engine) as session:
            session.execute(delete(EmployeeChannelBinding))
            session.execute(delete(Employee))
            session.execute(delete(Department))
            session.execute(delete(Company))
            session.commit()


def _add_binding(
    engine: Engine,
    *,
    employee_id: int,
    external_user_id: str,
    channel_type: str = NEXTCLOUD_CHANNEL_TYPE,
    status: str = "active",
    verified: bool = True,
) -> None:
    with Session(engine) as session:
        session.add(
            EmployeeChannelBinding(
                employee_id=employee_id,
                channel_type=channel_type,
                external_user_id=external_user_id,
                status=status,
                verified_at=datetime.now(timezone.utc) if verified else None,
            )
        )
        session.commit()


@dataclass
class StubVerifier:
    """进程内回验桩：返回配置的 uid 或抛配置的上游错误；绝不发网络请求。"""

    uid: str | None = "synthetic-user"
    error: NextcloudUpstreamError | None = None
    calls: int = field(default=0)
    closed: int = field(default=0)
    seen_credentials: list[NextcloudCredentials] = field(default_factory=list)
    seen_client_addr: list[str | None] = field(default_factory=list)
    seen_forwarded_for: list[str | None] = field(default_factory=list)

    async def verify_identity(
        self,
        credentials: NextcloudCredentials,
        *,
        client_addr: str | None = None,
        forwarded_for: str | None = None,
    ) -> IdentityVerification:
        self.calls += 1
        self.seen_credentials.append(credentials)
        self.seen_client_addr.append(client_addr)
        self.seen_forwarded_for.append(forwarded_for)
        if self.error is not None:
            raise self.error
        return IdentityVerification(uid=self.uid or "", verified_at=1_700_000_000.0)

    async def aclose(self) -> None:
        """记录关闭次数：缺省路径必须关闭，注入路径不得被关闭。"""
        self.closed += 1


def _resolve(engine: Engine, *, authorization: str, stub: StubVerifier, **kwargs):
    """在新 session 里跑一次解析并提交（成功审计随事务落库）。"""
    with Session(engine) as session:
        actor = _run(
            resolve_actor_from_nextcloud(
                session, authorization=authorization, adapter=stub, **kwargs
            )
        )
        session.commit()
        return actor


def _latest_audit_id(engine: Engine) -> int:
    """返回当前审计表最大 id（空表返回 0），用于只断言本用例新增的审计行。"""
    with Session(engine) as session:
        value = session.scalar(select(func.max(AuditEvent.id)))
    return int(value or 0)


def _rejection_audits(
    engine: Engine, *, after_id: int | None = None, **match: Any
) -> list[AuditEvent]:
    """按 details 键值过滤 ``channel_identity.rejected`` 审计行（默认限 nextcloud）。

    ``after_id`` 非空时只返回该 id 之后新增的行：``audit_events`` 是只增表，
    其他测试（如 mcp 目录的网关用例）写入的拒绝审计会跨测试留存，本用例只对
    自己产生的行做断言。
    """
    match = {"channel_type": NEXTCLOUD_CHANNEL_TYPE, **match}
    stmt = select(AuditEvent).where(
        AuditEvent.action == "channel_identity.rejected",
        AuditEvent.resource_type == "channel_identity",
    )
    if after_id is not None:
        stmt = stmt.where(AuditEvent.id > after_id)
    with Session(engine) as session:
        rows = session.scalars(stmt.order_by(AuditEvent.id)).all()
    out = []
    for row in rows:
        details = row.details or {}
        if all(details.get(key) == value for key, value in match.items()):
            out.append(row)
    return out


def _resolved_audits(engine: Engine, *, resource_id: str) -> list[AuditEvent]:
    stmt = select(AuditEvent).where(
        AuditEvent.action == NEXTCLOUD_RESOLVED_AUDIT_ACTION,
        AuditEvent.resource_id == resource_id,
    )
    with Session(engine) as session:
        return list(session.scalars(stmt).all())


# --- 成功路径 ------------------------------------------------------------------


def test_basic_credentials_resolve_bound_employee(engine: Engine, org: Org) -> None:
    """Basic 凭据 + 已核验绑定 → 主体来自数据库，assurance = verified_session。"""
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id="synthetic-user")
    stub = StubVerifier(uid="synthetic-user")
    actor = _resolve(engine, authorization=SYNTHETIC_BASIC, stub=stub)

    assert actor.employee_id == org.active_employee.id
    assert actor.identity.company_id == org.company.id
    assert actor.governance.identity_assurance == "verified_session"
    assert actor.governance.principal_type == "person"
    assert stub.calls == 1
    assert stub.seen_credentials[0].scheme == "Basic"
    # 来源归因参数按契约透传给适配器（TH-36）。
    assert stub.seen_client_addr == [None]
    assert stub.seen_forwarded_for == [None]


def test_bearer_credentials_map_to_verified_signed_token(
    engine: Engine, org: Org
) -> None:
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id="synthetic-user")
    stub = StubVerifier(uid="synthetic-user")
    actor = _resolve(engine, authorization=SYNTHETIC_BEARER, stub=stub)
    assert actor.governance.identity_assurance == "verified_signed_token"


def test_source_attribution_is_forwarded_to_adapter(engine: Engine, org: Org) -> None:
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id="synthetic-user")
    stub = StubVerifier(uid="synthetic-user")
    _resolve(
        engine,
        authorization=SYNTHETIC_BASIC,
        stub=stub,
        client_addr="203.0.113.10",
        forwarded_for="203.0.113.10",
    )
    assert stub.seen_client_addr == ["203.0.113.10"]
    assert stub.seen_forwarded_for == ["203.0.113.10"]


def test_success_writes_resolved_audit_without_plaintext_uid(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """成功路径有审计：actor=员工、uid 只以加盐哈希出现、不含凭据片段。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id="synthetic-user")
    actor = _resolve(engine, authorization=SYNTHETIC_BASIC, stub=StubVerifier())

    events = _resolved_audits(
        engine, resource_id=actor.governance.principal_id
    )
    assert len(events) == 1
    event = events[0]
    assert event.actor_id == org.active_employee.id
    details = event.details or {}
    assert details.get("channel_type") == NEXTCLOUD_CHANNEL_TYPE
    uid_hash = details.get("external_user_id_hash")
    assert isinstance(uid_hash, str) and uid_hash
    rendered = f"{event.action} {event.resource_type} {event.resource_id} {details}"
    assert "synthetic-user" not in rendered, "uid plaintext must never be audited"
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in rendered, "credential material must never be audited"


# --- uid 精确匹配 --------------------------------------------------------------


def test_uid_matches_binding_exactly_case_sensitive(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """绑定记大写变体、上游返回小写 uid → 不做大小写归一，按未绑定拒绝。"""
    from app.identity.channel_routing import hash_channel_identity

    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    _add_binding(
        engine, employee_id=org.active_employee.id, external_user_id="Synthetic-User"
    )
    stub = StubVerifier(uid="synthetic-user")
    with pytest.raises(AuthError) as excinfo:
        _resolve(engine, authorization=SYNTHETIC_BASIC, stub=stub)
    assert excinfo.value.code == "unauthorized"
    # 内部原因可从审计区分（unbound），但对外文案与其它拒绝完全一致。
    expected_hash = hash_channel_identity(NEXTCLOUD_CHANNEL_TYPE, "synthetic-user")
    audits = [
        row
        for row in _rejection_audits(engine, reason="unbound")
        if row.resource_id == expected_hash
    ]
    assert audits, "case-mismatch rejection must be audited as unbound"


# --- 拒绝矩阵：对外不可区分 ------------------------------------------------------


def _collect_rejections(engine: Engine, org: Org, marker: str) -> list[AuthError]:
    """构造全部拒绝原因，返回各自的统一 401 异常（marker 保证 uid 跨调用唯一）。"""
    _add_binding(
        engine, employee_id=org.active_employee.id,
        external_user_id=f"nc-revoked-{marker}", status="revoked",
    )
    _add_binding(
        engine, employee_id=org.active_employee.id,
        external_user_id=f"nc-unverified-{marker}", verified=False,
    )
    _add_binding(
        engine, employee_id=org.inactive_employee.id,
        external_user_id=f"nc-inactive-emp-{marker}",
    )
    _add_binding(
        engine, employee_id=org.foreign_employee.id,
        external_user_id=f"nc-foreign-{marker}",
    )

    rejections: list[AuthError] = []

    def _expect_reject(**kwargs):
        stub = kwargs.pop("stub")
        with pytest.raises(AuthError) as excinfo:
            _resolve(engine, stub=stub, **kwargs)
        rejections.append(excinfo.value)

    # 1) 凭据验证失败（上游回验拒绝）。
    _expect_reject(
        authorization=SYNTHETIC_BASIC,
        stub=StubVerifier(error=NextcloudUpstreamError("upstream_unauthorized", status=401)),
    )
    # 2) 未绑定。
    _expect_reject(
        authorization=SYNTHETIC_BASIC, stub=StubVerifier(uid=f"nc-never-bound-{marker}")
    )
    # 3) 已解绑。
    _expect_reject(
        authorization=SYNTHETIC_BASIC, stub=StubVerifier(uid=f"nc-revoked-{marker}")
    )
    # 4) 未核验。
    _expect_reject(
        authorization=SYNTHETIC_BASIC, stub=StubVerifier(uid=f"nc-unverified-{marker}")
    )
    # 5) 员工非 active。
    _expect_reject(
        authorization=SYNTHETIC_BASIC, stub=StubVerifier(uid=f"nc-inactive-emp-{marker}")
    )
    # 6) 公司不匹配（调用方期望本公司，绑定指向他司员工）。
    _expect_reject(
        authorization=SYNTHETIC_BASIC,
        stub=StubVerifier(uid=f"nc-foreign-{marker}"),
        expected_company_id=org.company.id,
    )
    return rejections


def test_all_rejections_are_externally_indistinguishable(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    rejections = _collect_rejections(engine, org, "indist")
    assert len(rejections) == 6
    for exc in rejections:
        assert exc.status_code == 401
        assert exc.code == "unauthorized"
        assert exc.message == "authentication required"
        rendered = f"{exc!r} {exc}"
        for fragment in SECRET_FRAGMENTS:
            assert fragment not in rendered
        for uid in (
            "nc-revoked-indist",
            "nc-unverified-indist",
            "nc-inactive-emp-indist",
            "nc-foreign-indist",
            "nc-never-bound-indist",
        ):
            assert uid not in rendered


def test_rejection_reasons_are_audited_not_exposed(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """具体拒绝原因只进审计 details；审计身份只记加盐哈希。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    _collect_rejections(engine, org, "audit")

    revoked = _rejection_audits(engine, reason="revoked")
    unverified = _rejection_audits(engine, reason="unverified")
    inactive = _rejection_audits(engine, reason="employee_inactive")
    company = _rejection_audits(engine, reason="company_mismatch")
    unbound = _rejection_audits(engine, reason="unbound")
    verification = _rejection_audits(engine, reason="verification_failed")
    assert revoked and unverified and inactive and company and unbound
    assert verification, "verification failures must be audited too"

    for row in revoked + unverified + inactive + company + unbound + verification:
        details = row.details or {}
        assert details.get("channel_type") == NEXTCLOUD_CHANNEL_TYPE
        rendered = str(details)
        assert "nc-revoked" not in rendered
        for fragment in SECRET_FRAGMENTS:
            assert fragment not in rendered
        if row.resource_id is not None:
            # resource_id 是加盐哈希（64 位十六进制），不是 uid 原文。
            assert len(row.resource_id) == 64


def test_unauthenticated_flood_is_deduped_in_audit(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """未认证流量（验证失败 / 非法凭据）的拒绝审计受 60 秒去重窗口约束。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    before = len(_rejection_audits(engine, reason="verification_failed"))
    for _ in range(3):
        stub = StubVerifier(error=NextcloudUpstreamError("upstream_unauthorized", status=401))
        with pytest.raises(AuthError):
            _resolve(engine, authorization=SYNTHETIC_BASIC, stub=stub)
    after = len(_rejection_audits(engine, reason="verification_failed"))
    assert after <= before + 1, "dedupe window must bound write amplification"


# --- 上游可用性失败：503 语义，不混入身份拒绝（M1） ------------------------------


_AVAILABILITY_ERRORS = [
    NextcloudUpstreamError("upstream_timeout", detail="ReadTimeout"),
    NextcloudUpstreamError("upstream_connection_error", detail="ConnectError"),
    NextcloudUpstreamError("upstream_unavailable", status=503, detail="upstream_503"),
    NextcloudUpstreamError("upstream_unexpected_status", status=503, detail="status_503"),
    NextcloudUpstreamError("upstream_unexpected_status", status=500, detail="status_500"),
    NextcloudUpstreamError("upstream_unexpected_status", status=429, detail="status_429"),
    NextcloudUpstreamError("upstream_unexpected_status", status=404, detail="status_404"),
    NextcloudUpstreamError("upstream_unexpected_status", status=None),
]


@pytest.mark.parametrize(
    "error",
    _AVAILABILITY_ERRORS,
    ids=["timeout", "connection_error", "unavailable_503", "unexpected_503",
         "unexpected_500", "unexpected_429", "unexpected_404", "unexpected_none"],
)
def test_upstream_availability_failures_are_503_not_401(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch, error: NextcloudUpstreamError
) -> None:
    """上游不可达/异常状态 → 503 ``ServiceUnavailableError``（不重试、不泄露细节）。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    stub = StubVerifier(error=error)
    with pytest.raises(ServiceUnavailableError) as excinfo:
        _resolve(engine, authorization=SYNTHETIC_BASIC, stub=stub)
    exc = excinfo.value
    assert exc.status_code == 503
    assert exc.code == "service_unavailable"
    assert stub.calls == 1, "availability failure must not trigger a retry"
    rendered = f"{exc!r} {exc} {exc.message}"
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in rendered
    assert "synthetic-user" not in rendered
    if error.detail:
        assert error.detail not in rendered, "upstream detail must not leak"
    assert "503" not in rendered and "429" not in rendered and "404" not in rendered


def test_availability_rejections_have_distinct_audit_reason_and_dedupe(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    """可用性失败记独立原因码 ``upstream_unavailable``，走去重窗口、不记上游 detail。"""
    # 每个用例使用独立盐：既隔离其它用例留下的同原因审计（它们可能用不同盐或
    # 无盐），又让本用例的首次失败必然落一条新审计，后续调用在去重窗口内合并。
    monkeypatch.setenv(SALT_ENV, f"{TEST_SALT}:{request.node.name}")
    watermark = _latest_audit_id(engine)
    errors = (
        NextcloudUpstreamError("upstream_timeout", detail="ReadTimeout"),
        NextcloudUpstreamError("upstream_connection_error", detail="ConnectError"),
        NextcloudUpstreamError("upstream_unavailable", status=503, detail="upstream_503"),
        NextcloudUpstreamError("upstream_unexpected_status", status=503, detail="status_503"),
    )
    for error in errors:
        with pytest.raises(ServiceUnavailableError):
            _resolve(engine, authorization=SYNTHETIC_BASIC, stub=StubVerifier(error=error))
    rows = _rejection_audits(
        engine, after_id=watermark, reason="upstream_unavailable"
    )
    assert rows, "availability failures must be audited under their own reason"
    assert len(rows) <= 1, "60 s dedupe window must bound audit write amplification"

    expected_hash = hash_channel_identity(NEXTCLOUD_CHANNEL_TYPE, "")
    for row in rows:
        assert row.action == "channel_identity.rejected"
        assert row.resource_id == expected_hash, "identity unknown → hash of the empty id"
        details = row.details or {}
        assert set(details) <= {"channel_type", "reason", "external_user_id_hash"}
        assert details.get("channel_type") == NEXTCLOUD_CHANNEL_TYPE
        assert details.get("reason") == "upstream_unavailable"
        rendered = str(details)
        for fragment in SECRET_FRAGMENTS:
            assert fragment not in rendered
        for leaked in ("ReadTimeout", "ConnectError", "upstream_503", "status_503"):
            assert leaked not in rendered, "upstream detail must not enter the audit"


_IDENTITY_REJECTION_ERRORS = [
    NextcloudUpstreamError(
        "upstream_unauthorized",
        status=401,
        detail="status_401",
        www_authenticate='Bearer resource_metadata="https://<nextcloud-url>/.well-known/oauth-protected-resource"',
    ),
    NextcloudUpstreamError("upstream_forbidden", status=403, detail="status_403"),
    NextcloudUpstreamError("upstream_bad_response", detail="body_not_json"),
    NextcloudUpstreamError("upstream_bad_response", status=200, detail="x_user_id_missing"),
    NextcloudUpstreamError("upstream_protocol_version_mismatch", detail="upstream_reported_other_version"),
    NextcloudUpstreamError("upstream_jsonrpc_error", status=200, detail="jsonrpc_code_-32602"),
    NextcloudUpstreamError("upstream_method_not_allowed", status=405, detail="status_405"),
    NextcloudUpstreamError("upstream_not_acceptable", status=406, detail="status_406"),
    # 未列举/默认分支（如缺 X-User-Id 的适配器码、响应过大、未来新增码）也 fail closed 到统一 401。
    NextcloudUpstreamError("identity_header_missing", status=200, detail="x_user_id_missing"),
    NextcloudUpstreamError("upstream_response_too_large", status=200, detail="bytes_gt_524288"),
    NextcloudUpstreamError("future_unknown_code", status=200),
]


@pytest.mark.parametrize(
    "error",
    _IDENTITY_REJECTION_ERRORS,
    ids=["unauthorized_401", "forbidden_403", "bad_response_json", "bad_response_no_uid",
         "protocol_version_mismatch", "jsonrpc_error", "method_not_allowed_405",
         "not_acceptable_406", "identity_header_missing", "response_too_large",
         "unknown_default"],
)
def test_identity_trust_failures_stay_uniform_401(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch, error: NextcloudUpstreamError
) -> None:
    """身份/信任类回验失败（含未列举默认分支）保持统一 401 ``verification_failed``。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    availability_before = len(_rejection_audits(engine, reason="upstream_unavailable"))
    stub = StubVerifier(error=error)
    with pytest.raises(AuthError) as excinfo:
        _resolve(engine, authorization=SYNTHETIC_BASIC, stub=stub)
    exc = excinfo.value
    assert exc.status_code == 401
    assert exc.code == "unauthorized"
    assert exc.message == "authentication required"
    assert stub.calls == 1, "verification failure must not be retried"
    rendered = f"{exc!r} {exc} {exc.message}"
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in rendered
    assert "synthetic-user" not in rendered
    if error.www_authenticate:
        assert error.www_authenticate not in rendered, "upstream challenge must not pass through"
    rows = _rejection_audits(engine, reason="verification_failed")
    assert rows, "identity/trust rejections must stay audited as verification_failed"
    assert (
        len(_rejection_audits(engine, reason="upstream_unavailable")) == availability_before
    ), "identity failures must not be classified as availability failures"


# --- 投影阶段治理拒绝：仍归入统一 401（N2） --------------------------------------


def test_projection_stage_governance_race_is_uniform_401_and_audited(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """绑定已通过、投影前员工瞬间非 active（竞态）→ 统一 401 + 加盐哈希审计。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    uid = "synthetic-projection-race"
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id=uid)
    real_resolve = principal_module.resolve_principal

    def racing_resolve(session: Session, **kwargs: Any):
        principal = real_resolve(session, **kwargs)
        employee = session.get(Employee, principal.employee_id)
        assert employee is not None
        employee.status = "inactive"
        session.flush()
        return principal

    monkeypatch.setattr(principal_module, "resolve_principal", racing_resolve)
    with pytest.raises(AuthError) as excinfo:
        _resolve(engine, authorization=SYNTHETIC_BASIC, stub=StubVerifier(uid=uid))
    exc = excinfo.value
    assert exc.status_code == 401
    assert exc.code == "unauthorized"
    assert exc.message == "authentication required"
    assert "synthetic-projection-race" not in f"{exc!r} {exc} {exc.message}"

    expected_hash = hash_channel_identity(NEXTCLOUD_CHANNEL_TYPE, uid)
    assert expected_hash is not None
    audits = [
        row
        for row in _rejection_audits(engine, reason="principal_disabled")
        if row.resource_id == expected_hash
    ]
    assert audits, "projection denial must be audited under the verified uid's salted hash"
    rendered = str(audits[-1].details or {})
    assert uid not in rendered, "uid plaintext must never be audited"
    for fragment in SECRET_FRAGMENTS:
        assert fragment not in rendered


def test_inactive_governance_principal_from_projection_is_uniform_401(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``require_active()`` 抛出的 GovernanceError 也被归入统一 401 + 审计。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    uid = "synthetic-projection-stale"
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id=uid)

    def stale_employee_principal(
        session: Session,
        *,
        employee_id: int,
        identity_assurance: str,
        principal_type: str,
    ) -> GovernancePrincipal:
        return GovernancePrincipal(
            principal_id=f"prin_{employee_id:04d}",
            principal_type=principal_type,
            employee_id=employee_id,
            service_identity_id=None,
            company_id=org.company.id,
            role_ids=(),
            account_status="inactive",
            identity_assurance=identity_assurance,
        )

    monkeypatch.setattr(
        principal_module, "resolve_employee_principal", stale_employee_principal
    )
    with pytest.raises(AuthError) as excinfo:
        _resolve(engine, authorization=SYNTHETIC_BASIC, stub=StubVerifier(uid=uid))
    exc = excinfo.value
    assert exc.status_code == 401
    assert exc.code == "unauthorized"
    assert exc.message == "authentication required"
    assert uid not in f"{exc!r} {exc} {exc.message}"

    expected_hash = hash_channel_identity(NEXTCLOUD_CHANNEL_TYPE, uid)
    audits = [
        row
        for row in _rejection_audits(engine, reason="principal_disabled")
        if row.resource_id == expected_hash
    ]
    assert audits, "require_active denial must be audited as principal_disabled"
    assert uid not in str(audits[-1].details or {})


# --- 歧义（防御性「必须恰好一条」） ----------------------------------------------


@contextmanager
def _session_with_duplicate_binding(
    engine: Engine, *, employee_id: int, external_user_id: str
) -> Iterator[Session]:
    """事务内临时移除唯一约束并插入两条同键绑定，退出时回滚（真实 SQL 构造歧义）。"""
    with engine.connect() as conn:
        trans = conn.begin()
        try:
            conn.execute(
                text(
                    "ALTER TABLE employee_channel_bindings "
                    f"DROP CONSTRAINT {_UNIQUE_CONSTRAINT}"
                )
            )
            insert = text(
                "INSERT INTO employee_channel_bindings "
                "(employee_id, channel_type, external_user_id, status, verified_at) "
                "VALUES (:e, :c, :x, 'active', now())"
            )
            conn.execute(
                insert,
                {"e": employee_id, "c": NEXTCLOUD_CHANNEL_TYPE, "x": external_user_id},
            )
            conn.execute(
                insert,
                {"e": employee_id, "c": NEXTCLOUD_CHANNEL_TYPE, "x": external_user_id},
            )
            with Session(bind=conn) as session:
                yield session
        finally:
            trans.rollback()


def test_ambiguous_binding_is_rejected_uniformly(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    with pytest.raises(AuthError) as excinfo:
        with _session_with_duplicate_binding(
            engine,
            employee_id=org.active_employee.id,
            external_user_id="nc-ambiguous",
        ) as session:
            _run(
                resolve_actor_from_nextcloud(
                    session,
                    authorization=SYNTHETIC_BASIC,
                    adapter=StubVerifier(uid="nc-ambiguous"),
                )
            )
    assert excinfo.value.status_code == 401
    assert excinfo.value.message == "authentication required"
    with engine.connect() as conn:
        restored = conn.execute(
            text("SELECT 1 FROM pg_constraint WHERE conname = :n"),
            {"n": _UNIQUE_CONSTRAINT},
        ).scalar()
    assert restored == 1, "unique constraint must be restored after rollback"


# --- 配置缺失 ------------------------------------------------------------------


def test_missing_config_via_default_adapter_path(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """未配置上游 URL 时，缺省（adapter=None）路径在请求期 fail closed 为 503。"""
    monkeypatch.delenv("AJAIMGR_NEXTCLOUD_UPSTREAM_URL", raising=False)
    with Session(engine) as session:
        with pytest.raises(ServiceUnavailableError) as excinfo:
            _run(
                resolve_actor_from_nextcloud(
                    session, authorization=SYNTHETIC_BASIC, adapter=None
                )
            )
    assert excinfo.value.status_code == 503
    assert excinfo.value.code == "service_unavailable"


# --- 适配器生命周期：缺省新建者必须关闭，注入者绝不关闭（N1） --------------------


def test_default_adapter_is_closed_on_success(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``adapter=None``：经工厂新建的适配器在成功返回前 ``aclose()`` 恰好一次。"""
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id="synthetic-user")
    built: list[StubVerifier] = []

    def factory() -> StubVerifier:
        stub = StubVerifier(uid="synthetic-user")
        built.append(stub)
        return stub

    monkeypatch.setattr(principal_module, "nextcloud_adapter_from_env", factory)
    with Session(engine) as session:
        actor = _run(
            resolve_actor_from_nextcloud(session, authorization=SYNTHETIC_BASIC)
        )
        session.commit()
    assert actor.employee_id == org.active_employee.id
    assert len(built) == 1
    assert built[0].calls == 1
    assert built[0].closed == 1, "an adapter built for this call must be closed once"


@pytest.mark.parametrize(
    "authorization, error, expected",
    [
        ("Digest c3ludGhldGlj", None, AuthError),
        (
            SYNTHETIC_BASIC,
            NextcloudUpstreamError("upstream_unauthorized", status=401),
            AuthError,
        ),
        (
            SYNTHETIC_BASIC,
            NextcloudUpstreamError("upstream_forbidden", status=403),
            AuthError,
        ),
        (
            SYNTHETIC_BASIC,
            NextcloudUpstreamError("upstream_timeout", detail="ReadTimeout"),
            ServiceUnavailableError,
        ),
    ],
    ids=["invalid_credentials", "upstream_401", "upstream_403", "upstream_timeout"],
)
def test_default_adapter_is_closed_on_rejection_paths(
    engine: Engine,
    org: Org,
    monkeypatch: pytest.MonkeyPatch,
    authorization: str,
    error: NextcloudUpstreamError | None,
    expected: type[Exception],
) -> None:
    """缺省路径的每一条拒绝分支（凭据非法 / 身份拒绝 / 可用性 503）都关闭适配器。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    built: list[StubVerifier] = []

    def factory() -> StubVerifier:
        stub = StubVerifier(error=error)
        built.append(stub)
        return stub

    monkeypatch.setattr(principal_module, "nextcloud_adapter_from_env", factory)
    with Session(engine) as session:
        with pytest.raises(expected):
            _run(
                resolve_actor_from_nextcloud(session, authorization=authorization)
            )
    assert len(built) == 1
    assert built[0].closed == 1, "rejection paths must still close the built adapter"


def test_default_adapter_is_closed_when_projection_rejects(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """回验成功但绑定拒绝（投影阶段）时，缺省适配器同样被关闭一次。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    built: list[StubVerifier] = []

    def factory() -> StubVerifier:
        stub = StubVerifier(uid="never-bound-default-adapter")
        built.append(stub)
        return stub

    monkeypatch.setattr(principal_module, "nextcloud_adapter_from_env", factory)
    with Session(engine) as session:
        with pytest.raises(AuthError):
            _run(
                resolve_actor_from_nextcloud(session, authorization=SYNTHETIC_BASIC)
            )
    assert len(built) == 1
    assert built[0].calls == 1
    assert built[0].closed == 1


def test_injected_adapter_is_never_closed(
    engine: Engine, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    """注入适配器归调用方所有：成功与拒绝后都不得调用其 ``aclose()``。"""
    monkeypatch.setenv(SALT_ENV, TEST_SALT)
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id="synthetic-user")

    ok = StubVerifier(uid="synthetic-user")
    actor = _resolve(engine, authorization=SYNTHETIC_BASIC, stub=ok)
    assert actor.employee_id == org.active_employee.id
    assert ok.closed == 0, "an injected adapter must not be closed by this module"

    failing = StubVerifier(error=NextcloudUpstreamError("upstream_unauthorized", status=401))
    with pytest.raises(AuthError):
        _resolve(engine, authorization=SYNTHETIC_BASIC, stub=failing)
    assert failing.closed == 0

    unavailable = StubVerifier(error=NextcloudUpstreamError("upstream_unavailable", status=503))
    with pytest.raises(ServiceUnavailableError):
        _resolve(engine, authorization=SYNTHETIC_BASIC, stub=unavailable)
    assert unavailable.closed == 0

    # 投影阶段拒绝同样不能关闭注入适配器
    unbound = StubVerifier(uid="never-bound-injected")
    with pytest.raises(AuthError):
        _resolve(
            engine,
            authorization=SYNTHETIC_BASIC,
            stub=unbound,
        )
    assert unbound.closed == 0


# --- 凭据不落库 ------------------------------------------------------------------


def test_credentials_never_persisted(engine: Engine, org: Org) -> None:
    """成功解析后，凭据片段不出现在绑定表、员工表或任何审计行。"""
    _add_binding(engine, employee_id=org.active_employee.id, external_user_id="synthetic-user")
    _resolve(engine, authorization=SYNTHETIC_BASIC, stub=StubVerifier())

    with Session(engine) as session:
        binding = session.scalars(
            select(EmployeeChannelBinding).where(
                EmployeeChannelBinding.channel_type == NEXTCLOUD_CHANNEL_TYPE
            )
        ).all()
        assert len(binding) == 1
        assert binding[0].external_user_id == "synthetic-user"  # uid，不是凭据
        rows = session.scalars(select(AuditEvent)).all()
    for row in rows:
        rendered = f"{row.action}|{row.resource_type}|{row.resource_id}|{row.request_id}|{row.details}"
        for fragment in SECRET_FRAGMENTS:
            assert fragment not in rendered
