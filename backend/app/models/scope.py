from datetime import datetime

from sqlalchemy import ForeignKey, String
from sqlalchemy.dialects.postgresql import CIDR
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models._types import created_at, str_enum


class ScopeRuleModel(Base):
    __tablename__ = "scope_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    cidr: Mapped[str] = mapped_column(CIDR, nullable=False, index=True)
    type: Mapped[str] = mapped_column(str_enum("allow", "deny", name="scope_rule_type"), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500))
    # 사람이 만든 행은 NULL. AWS 수집기가 자동 등록한 행은 "aws:<account_pk>" (D-044)
    managed_by: Mapped[str | None] = mapped_column(String(64), index=True)
    # NULL = 전역 규칙(admin만 봄). 팀 규칙은 그 팀 사용자의 가시 범위를 정한다 (D-052)
    owner_team_id: Mapped[int | None] = mapped_column(ForeignKey("teams.id", ondelete="RESTRICT"), index=True)
    created_by: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = created_at()
