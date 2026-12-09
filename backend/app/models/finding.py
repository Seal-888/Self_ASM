from datetime import datetime
from typing import Any

from sqlalchemy import ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models._types import SEVERITIES, seen_at, str_enum

FINDING_STATUSES = ("open", "fixed", "accepted")
FINDING_SOURCES = ("rule", "nuclei", "tlsx", "prowler")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_status_severity", "status", "severity"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    service_id: Mapped[int | None] = mapped_column(ForeignKey("services.id", ondelete="SET NULL"))
    port: Mapped[int | None] = mapped_column()
    source: Mapped[str] = mapped_column(str_enum(*FINDING_SOURCES, name="finding_source"), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(200), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(str_enum(*SEVERITIES, name="severity"), nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    status: Mapped[str] = mapped_column(str_enum(*FINDING_STATUSES, name="finding_status"), nullable=False, server_default="open")
    status_note: Mapped[str | None] = mapped_column(Text)
    # host + port + source + rule_id (+ matched_at) 해시. 같은 문제는 한 행으로 upsert된다.
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    last_scan_job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"))
    first_seen: Mapped[datetime] = seen_at()
    last_seen: Mapped[datetime] = seen_at()

    host = relationship("Host", back_populates="findings")
