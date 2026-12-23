"""身份与权限（RBAC）数据模型：roles、permissions 与员工绑定。

结构由任务 W1-2 固定，并对齐：

* ``docs/archive/LEGACY_EXPENSE_PLAN.md`` §8「身份、Profile 与权限」与 §9「权限模型」；
* ``docs/research/W0-1-weixin-ilink.md`` §6.5（(渠道, 渠道用户 ID) 复合身份键）；
* ``docs/research/W0-2-profile-isolation.md`` §4（身份路由协议草案）。

关键不变量：

* ``employee_channel_bindings`` 的唯一键是复合键 ``(channel_type,
  external_user_id)``（W0-1 §6.5）：渠道用户 ID 绝不跨渠道复用，因此
  **不得**退化为只对 ``external_user_id`` 唯一。
* ``permissions.scope`` 限定为 ``own``/``team``/``company``/``authorized``，
  对应 PLAN §9 的资源/数据范围控制维度。
* 授权默认拒绝、最小权限（PLAN §9 强制规则），本层只承载数据，判定在后端。
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.models.organization import TimestampMixin


class Role(TimestampMixin, Base):
    """角色：权限集合的命名分组（PLAN §8 ``roles(id, name)``）。"""

    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)


class Permission(TimestampMixin, Base):
    """权限：``(resource, action, scope)`` 三元组，scope 表达数据范围。"""

    __tablename__ = "permissions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    resource: Mapped[str] = mapped_column(Text, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    scope: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'own'")
    )

    __table_args__ = (
        UniqueConstraint(
            "resource",
            "action",
            "scope",
            name="uq_permissions_resource_action_scope",
        ),
        CheckConstraint(
            "scope IN ('own', 'team', 'company', 'authorized')",
            name="scope_allowed",
        ),
    )


class EmployeeRole(Base):
    """员工-角色授予关系；``granted_by`` 记录授权人（PLAN §9 需审计）。"""

    __tablename__ = "employee_roles"

    employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("employees.id", ondelete="CASCADE"),
        primary_key=True,
    )
    role_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
    )
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    granted_by: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("employees.id", ondelete="SET NULL"),
        nullable=True,
    )


class RolePermission(Base):
    """角色-权限关联（纯连接表，复合主键）。"""

    __tablename__ = "role_permissions"

    role_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
    )
    permission_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("permissions.id", ondelete="CASCADE"),
        primary_key=True,
    )


class EmployeeChannelBinding(TimestampMixin, Base):
    """渠道身份绑定：``(channel_type, external_user_id)`` → 内部员工 ID。

    复合唯一键来自 W0-1 §6.5 / W0-2 §4.2：渠道用户 ID 跨渠道不复用，路由以
    「(渠道, 渠道用户 ID)」为身份真源；未绑定/已解绑默认拒绝（status）。
    """

    __tablename__ = "employee_channel_bindings"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("employees.id", ondelete="CASCADE"),
        nullable=False,
    )
    channel_type: Mapped[str] = mapped_column(Text, nullable=False)
    external_user_id: Mapped[str] = mapped_column(Text, nullable=False)
    external_account_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'active'")
    )

    __table_args__ = (
        # 复合身份键：绝不可退化为仅 external_user_id 唯一（W0-1 §6.5）。
        UniqueConstraint(
            "channel_type",
            "external_user_id",
            name="uq_employee_channel_bindings_channel_type",
        ),
        CheckConstraint("status IN ('active', 'revoked')", name="status_allowed"),
        Index("ix_employee_channel_bindings_employee_id", "employee_id"),
    )


class HubToken(Base):
    """Hub Opaque Token：仅存 SHA-256 摘要与独立标识（P1C-1，Issue #160）。

    表结构与迁移 ``0018_hub_tokens`` 一一对应：

    * ``token_hash`` 是令牌明文的 SHA-256 十六进制小写摘要（64 位），全局唯一；
      **明文从不落库**，本 ORM 对象只承载摘要与结构化绑定字段；
    * ``company_id`` / ``employee_id`` / ``audience``（固定 ``'hub'``）/
      ``scopes``（非空、去重、按字典序的 JSONB 字符串数组）显式绑定令牌归属；
    * ``issued_by_employee_id`` / ``issued_at`` / ``expires_at`` 记录签发，
      ``rotated_from_token_id`` 记录轮换来源（可空、唯一）；
    * ``revoked_at`` / ``revocation_reason`` / ``revoked_by_employee_id`` 记录
      单向撤销（三者由数据库 CHECK 与触发器约束：要么都未写，要么已写且不可再改）。

    数据库层触发器拒绝任何 ``DELETE``、冻结身份 / 绑定 / 签发列、并保证撤销
    只能写入一次；行在过期 / 撤销后永久保留，本模型不提供删除路径。
    """

    __tablename__ = "hub_tokens"

    token_id: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=True
    )
    token_hash: Mapped[str] = mapped_column(Text, nullable=False)
    company_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("companies.id", ondelete="RESTRICT"),
        nullable=False,
    )
    employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("employees.id", ondelete="RESTRICT"),
        nullable=False,
    )
    audience: Mapped[str] = mapped_column(Text, nullable=False)
    scopes: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    issued_by_employee_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("employees.id", ondelete="RESTRICT"),
        nullable=False,
    )
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    rotated_from_token_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("hub_tokens.token_id", ondelete="RESTRICT"),
        nullable=True,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revocation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_by_employee_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("employees.id", ondelete="RESTRICT"),
        nullable=True,
    )

    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_hub_tokens_token_hash"),
        UniqueConstraint(
            "rotated_from_token_id",
            name="uq_hub_tokens_rotated_from_token_id",
        ),
        CheckConstraint(
            "token_hash ~ '^[a-f0-9]{64}$'",
            name="token_hash_format",
        ),
        CheckConstraint("audience = 'hub'", name="audience_hub"),
        CheckConstraint(
            "jsonb_typeof(scopes) = 'array'",
            name="scopes_array",
        ),
        CheckConstraint(
            "NOT jsonb_path_exists(scopes, "
            "'$[*] ? (@.type() != \"string\")')",
            name="scopes_strings",
        ),
        CheckConstraint(
            "jsonb_array_length(scopes) BETWEEN 1 AND 32",
            name="scopes_count",
        ),
        CheckConstraint(
            "expires_at > issued_at",
            name="expires_after_issued",
        ),
        CheckConstraint(
            "revocation_reason IS NULL OR "
            "revocation_reason ~ '^[a-z][a-z0-9_]{0,63}$'",
            name="revocation_reason_format",
        ),
        CheckConstraint(
            "(revoked_at IS NULL) = (revocation_reason IS NULL)",
            name="revocation_reason_paired",
        ),
        CheckConstraint(
            "revoked_by_employee_id IS NULL OR revoked_at IS NOT NULL",
            name="revoked_by_requires_revoked",
        ),
        Index("ix_hub_tokens_company_employee", "company_id", "employee_id"),
        Index("ix_hub_tokens_company_id", "company_id"),
        Index("ix_hub_tokens_employee_id", "employee_id"),
        Index("ix_hub_tokens_issued_by_employee_id", "issued_by_employee_id"),
        Index("ix_hub_tokens_revoked_by_employee_id", "revoked_by_employee_id"),
    )


__all__ = [
    "EmployeeChannelBinding",
    "EmployeeRole",
    "HubToken",
    "Permission",
    "Role",
    "RolePermission",
]
