from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, LargeBinary, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models._types import created_at, str_enum

SCAN_PROFILES = ("quick", "standard", "deep")
SCAN_STATUSES = ("queued", "running", "succeeded", "partial", "failed", "cancelled")
ACTIVE_STATUSES = ("queued", "running")
TERMINAL_STATUSES = ("succeeded", "partial", "failed", "cancelled")


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (Index("ix_scan_jobs_target_status", "target_id", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), nullable=False)
    profile: Mapped[str] = mapped_column(str_enum(*SCAN_PROFILES, name="scan_profile"), nullable=False)
    status: Mapped[str] = mapped_column(str_enum(*SCAN_STATUSES, name="scan_status"), nullable=False, server_default="queued")
    # 마지막으로 알려진 진행률(실시간 값은 Redis). 종료 시 최종값을 여기에 보존한다.
    progress: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    stats: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    celery_task_id: Mapped[str | None] = mapped_column(String(64))
    requested_by: Mapped[str | None] = mapped_column(String(200))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    target = relationship("Target", back_populates="scan_jobs")


class ScanSnapshot(Base):
    __tablename__ = "scan_snapshots"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, unique=True)
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = created_at()


class ScanReport(Base):
    """스캔 요약 리포트 PDF (worker가 WeasyPrint로 생성). HTML은 요청 시 렌더링한다."""

    __tablename__ = "scan_reports"

    scan_job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), primary_key=True)
    pdf: Mapped[bytes | None] = mapped_column(LargeBinary)
    status: Mapped[str] = mapped_column(str_enum("pending", "ready", "failed", name="report_status"), nullable=False,
                                        server_default="pending")  # fmt: skip
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at()
    generated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Change(Base):
    """직전 성공 스캔 대비 변화 (app/worker/diff.py)."""

    __tablename__ = "changes"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    change_type: Mapped[str] = mapped_column(
        str_enum(
            "new_host",
            "new_port",
            "closed_port",
            "new_finding",
            "resolved_finding",
            "version_changed",
            name="change_type",
        ),
        nullable=False,
    )
    ref_table: Mapped[str] = mapped_column(String(64), nullable=False)
    ref_id: Mapped[int] = mapped_column(nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    created_at: Mapped[datetime] = created_at()
