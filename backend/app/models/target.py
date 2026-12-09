from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, Text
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
    # 사람이 만든 행은 NULL. AWS 수집기가 자동 등록한 행은 "aws:<account_pk>" (D-044)
    managed_by: Mapped[str | None] = mapped_column(String(64), index=True)
    owner: Mapped[str | None] = mapped_column(String(200))  # Phase 5
    # 정기 스캔 (Phase 3). 시각 해석은 SCHEDULE_TIMEZONE 기준, next_run_at은 UTC
    schedule_cron: Mapped[str | None] = mapped_column(String(100))
    schedule_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    schedule_profile: Mapped[str] = mapped_column(String(16), nullable=False, server_default="standard")
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_schedule_error: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = created_at()

    scan_jobs = relationship("ScanJob", back_populates="target", cascade="all, delete-orphan", passive_deletes=True)
