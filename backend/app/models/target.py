from datetime import datetime

from sqlalchemy import String
from sqlalchemy.dialects.postgresql import ARRAY, CIDR
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models._types import created_at


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(primary_key=True)
    value: Mapped[str] = mapped_column(CIDR, nullable=False, unique=True)  # 정규화된 네트워크 (단일 IP는 /32)
    label: Mapped[str | None] = mapped_column(String(200))
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(64)), nullable=False, server_default="{}")
    owner: Mapped[str | None] = mapped_column(String(200))  # Phase 5
    schedule_cron: Mapped[str | None] = mapped_column(String(100))  # Phase 3
    created_by: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = created_at()

    scan_jobs = relationship("ScanJob", back_populates="target", cascade="all, delete-orphan", passive_deletes=True)
