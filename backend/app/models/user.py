"""사용자·팀 (Phase 5, D-049/D-051).

인증은 OIDC IdP(Keycloak/Cognito)가 하고, 인가(역할·팀)는 앱 DB가 관리한다.
처음 로그인한 사용자는 role=NULL(권한 없음)로 생성되고, admin이 역할과 팀을 지정한다.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, String, Table, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models._types import created_at, str_enum

ROLES = ("viewer", "operator", "admin")
ROLE_RANK = {r: i + 1 for i, r in enumerate(ROLES)}  # viewer=1 < operator=2 < admin=3

team_members = Table(
    "team_members",
    Base.metadata,
    Column("team_id", ForeignKey("teams.id", ondelete="CASCADE"), primary_key=True),
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True),
)


class Team(Base):
    __tablename__ = "teams"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = created_at()

    members: Mapped[list["User"]] = relationship(secondary=team_members, back_populates="teams", order_by="User.id")


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("issuer", "sub"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    issuer: Mapped[str] = mapped_column(String(500), nullable=False)
    sub: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str | None] = mapped_column(String(320), index=True)
    name: Mapped[str | None] = mapped_column(String(200))
    username: Mapped[str | None] = mapped_column(String(200))
    role: Mapped[str | None] = mapped_column(str_enum(*ROLES, name="user_role"))
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="true")
    created_at: Mapped[datetime] = created_at()
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    teams: Mapped[list[Team]] = relationship(secondary=team_members, back_populates="members", order_by="Team.id")
