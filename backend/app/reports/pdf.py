"""스캔 리포트 PDF 생성 (worker 전용: WeasyPrint와 pango, 한글 폰트는 worker 이미지에만 있다)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import ScanJob, ScanReport
from app.reports.scan_report import render_scan_report

log = logging.getLogger(__name__)


def html_to_pdf(html: str) -> bytes:
    from weasyprint import HTML  # api 이미지에는 없으므로 지연 import

    return HTML(string=html, base_url=None).write_pdf()


def mark_pending(db: Session, job_id: int) -> None:
    stmt = insert(ScanReport).values(scan_job_id=job_id, status="pending")
    db.execute(stmt.on_conflict_do_update(index_elements=[ScanReport.scan_job_id], set_={"status": "pending", "error": None}))


def generate_report(db: Session, job_id: int, settings: Settings, converter=None) -> ScanReport | None:
    job = db.get(ScanJob, job_id)
    if job is None:
        return None
    mark_pending(db, job_id)
    report = db.get(ScanReport, job_id)
    try:
        report.pdf = (converter or html_to_pdf)(render_scan_report(db, job, settings))
        report.status, report.error, report.generated_at = "ready", None, datetime.now(UTC)
    except Exception as e:  # 리포트 실패가 스캔 결과에 영향을 주지 않게 한다
        log.exception("report generation failed for scan %s", job_id)
        report.pdf, report.status, report.error = None, "failed", f"{type(e).__name__}: {e}"[:500]
    db.commit()
    return report
