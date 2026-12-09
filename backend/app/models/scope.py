from datetime import datetime

from sqlalchemy import String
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
    owner_team_id: Mapped[int | None] = mapped_column()  # Phase 5: teams FK
    created_by: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = created_at()
