"""``polset_nextcloud`` 初始策略文档的服务层发布测试（Issue #111）。

使用真实 PostgreSQL 测试库（``app/tests/governance`` 的 ``session`` /
``org`` 夹具）：发布走既有服务层 ``create_draft`` + ``publish``，审计与
主体解析全部走真实路径，不 mock 策略引擎与审计。
"""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.audit.models import AuditEvent
from app.governance.errors import PolicyError
from app.governance.models import GovernancePolicyVersion
from app.governance.nextcloud_policy import (
    NEXTCLOUD_POLICY_SET_ID,
    initial_policy_document,
    publish_initial_policy,
)
from app.governance.policies import (
    content_hash,
    create_draft,
    get_active,
    parse_policy_document,
)
from app.governance.principal import (
    GovernancePrincipal,
    resolve_employee_principal,
)
from app.tests.governance.helpers import Org, admin_principal


def _audit(session, action: str, resource_id: str) -> AuditEvent | None:
    return session.scalar(
        select(AuditEvent).where(
            AuditEvent.action == action,
            AuditEvent.resource_id == resource_id,
        )
    )


def test_publish_initial_policy_publishes_and_audits(session: None, org: Org) -> None:
    actor = admin_principal(session, org)
    row = publish_initial_policy(session, actor)
    session.flush()

    assert row.policy_set_id == NEXTCLOUD_POLICY_SET_ID
    assert row.version == "1.0.0"
    assert row.status == "published"
    assert row.content_hash == content_hash(initial_policy_document("1.0.0"))

    resource_id = f"{NEXTCLOUD_POLICY_SET_ID}@1.0.0"
    draft_event = _audit(session, "governance.policy.draft_created", resource_id)
    published_event = _audit(session, "governance.policy.published", resource_id)
    assert draft_event is not None
    assert published_event is not None
    # 操作主体是已解析的治理主体（审计 actor 派生自主主体，非调用方指定）。
    assert draft_event.actor_id == org.admin.id
    assert published_event.actor_id == org.admin.id
    assert row.created_by_employee_id == org.admin.id


def test_published_document_is_retrievable_and_parses(session: None, org: Org) -> None:
    publish_initial_policy(session, admin_principal(session, org))
    session.flush()
    active = get_active(session, NEXTCLOUD_POLICY_SET_ID)
    assert active is not None
    parsed = parse_policy_document(active.document)
    assert parsed.default_effect == "deny"
    assert parsed.hard_denies == ()
    assert [rule.rule_id for rule in parsed.rules] == [
        "nc_read_call",
        "nc_write_preview",
        "nc_delete_approve",
        "nc_share_approve",
        "nc_link_approve",
        "nc_send_approve",
        "nc_write_confirm",
    ]


def test_polset_default_is_untouched_by_the_nextcloud_publish(
    session: None, org: Org
) -> None:
    publish_initial_policy(session, admin_principal(session, org))
    session.flush()
    assert get_active(session, "polset_default") is None
    versions = session.scalars(
        select(GovernancePolicyVersion).where(
            GovernancePolicyVersion.policy_set_id == "polset_default"
        )
    ).all()
    assert versions == []


def test_republishing_the_same_version_fails_closed(session: None, org: Org) -> None:
    actor = admin_principal(session, org)
    publish_initial_policy(session, actor)
    session.flush()
    with pytest.raises(PolicyError):
        create_draft(
            session,
            document=initial_policy_document("1.0.0"),
            principal=actor,
        )


def test_publication_requires_a_management_principal(session: None, org: Org) -> None:
    # 只有 identity/manage/company 权限的主体能发布；普通员工主体 fail closed。
    plain = resolve_employee_principal(session, employee_id=org.employee.id)
    assert isinstance(plain, GovernancePrincipal)
    with pytest.raises(Exception) as excinfo:  # noqa: PT011 - PolicyError 具体见下
        publish_initial_policy(session, plain)
    assert getattr(excinfo.value, "reason_code", None) == "capability_not_granted"
