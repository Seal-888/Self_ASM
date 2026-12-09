import logging
from datetime import UTC, datetime

from app.core.config import get_settings
from app.db.session import session_scope
from app.models import ScanJob
from app.worker import progress
from app.worker.celery_app import celery_app
from app.worker.pipeline import run_pipeline
from app.worker.progress import CancelCheck, ProgressTracker
from app.worker.reaper import reap_stale_scans

log = logging.getLogger(__name__)


@celery_app.task(name="asm.ping")
def ping() -> str:
    """워커 동작 확인용."""
    return "pong"


@celery_app.task(name="asm.maintenance.reap_stale_scans")
def reap_stale() -> list[int]:
    """beat가 1분마다 실행. 워커가 사라진 running 잡을 failed로 정리한다."""
    with session_scope() as db:
        return reap_stale_scans(db, progress.get_redis())


@celery_app.task(name="asm.scan.run", acks_late=True)
def run_scan(job_id: int) -> str:
    redis = progress.get_redis()
    with session_scope() as db:
        job = db.get(ScanJob, job_id, with_for_update=True)
        if job is None or job.status != "queued":
            log.info("scan %s skipped (status=%s)", job_id, job and job.status)
            return job.status if job else "missing"
        job.status = "running"
        job.started_at = datetime.now(UTC)
        db.commit()

        tracker = ProgressTracker(redis, job_id)
        should_cancel = CancelCheck(redis, job_id)
        should_cancel()  # 첫 생존 신호
        try:
            outcome = run_pipeline(db, job, get_settings(), listener=tracker, should_cancel=should_cancel)
        except Exception as e:  # 예상치 못한 오류도 잡이 running에 영원히 남지 않게 한다
            log.exception("scan %s crashed", job_id)
            db.rollback()
            outcome_status, error, stats = "failed", f"internal error: {type(e).__name__}", {}
        else:
            outcome_status, error, stats = outcome.status, outcome.error, outcome.stats

        job = db.get(ScanJob, job_id)
        job.status = outcome_status
        job.error = error
        job.stats = stats
        job.progress = tracker.finish(outcome_status)
        job.finished_at = datetime.now(UTC)
        db.commit()
        return outcome_status
