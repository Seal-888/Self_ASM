import logging
from datetime import UTC, datetime

from celery.signals import worker_ready

from app.core.config import get_settings
from app.db.session import session_scope
from app.models import ScanJob
from app.reports.pdf import generate_report
from app.services.audit import SYSTEM_WORKER, audit
from app.services.notify import notify_new_findings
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
    from app.aws.jobs import reap_stale_jobs

    with session_scope() as db:
        reaped = reap_stale_scans(db, progress.get_redis())
    with session_scope() as db:
        reap_stale_jobs(db, get_settings())
    return reaped


@celery_app.task(name="asm.maintenance.rescore_hosts")
def rescore_hosts() -> None:
    """모든 호스트 위험 점수 재계산. 산식(app/core/risk.py)이 바뀐 뒤 기존 점수를 맞추기 위해 워커 시작 시 1회 실행."""
    from app.worker.persist import update_risk_scores

    with session_scope() as db:
        update_risk_scores(db)


@worker_ready.connect
def _on_worker_ready(sender=None, **_):
    try:
        rescore_hosts.delay()
    except Exception as e:  # noqa: BLE001 - 시작을 막지 않는다
        log.warning("rescore_hosts enqueue failed: %s", type(e).__name__)


@celery_app.task(name="asm.scheduler.tick")
def scheduler_tick() -> list[int]:
    """beat가 1분마다 실행. 정기 스캔 시각이 된 대상에 스캔을 만든다."""
    from app.aws.jobs import run_due_accounts
    from app.worker.scheduler import run_due

    with session_scope() as db:
        started = run_due(db, progress.get_redis(), get_settings())
    with session_scope() as db:
        run_due_accounts(db, get_settings())
    return started


@celery_app.task(name="asm.aws.collect", acks_late=True)
def aws_collect(job_id: int) -> str:
    from app.aws.jobs import run_collect

    with session_scope() as db:
        return run_collect(db, job_id, get_settings())


@celery_app.task(name="asm.aws.prowler", acks_late=True)
def aws_prowler(job_id: int) -> str:
    from app.aws.jobs import run_prowler_job

    with session_scope() as db:
        return run_prowler_job(db, job_id, get_settings())


@celery_app.task(name="asm.aws.verify")
def aws_verify(account_pk: int) -> dict:
    from app.aws.jobs import verify
    from app.models import AwsAccount

    with session_scope() as db:
        account = db.get(AwsAccount, account_pk)
        if account is None:
            return {"ok": False, "error": "account not found"}
        result = verify(account, get_settings())
        if result["ok"]:
            account.verified_at = datetime.now(UTC)
            db.commit()
        return result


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
            outcome_status, error, stats, changes = "failed", f"internal error: {type(e).__name__}", {}, []
        else:
            outcome_status, error, stats, changes = outcome.status, outcome.error, outcome.stats, outcome.changes

        job = db.get(ScanJob, job_id)
        job.status = outcome_status
        job.error = error
        job.stats = stats
        job.progress = tracker.finish(outcome_status)
        job.finished_at = datetime.now(UTC)
        db.commit()

        if outcome_status in ("succeeded", "partial"):
            _after_scan(db, job, changes)
        return outcome_status


def _after_scan(db, job: ScanJob, changes) -> None:
    """후처리 (실패해도 스캔 결과에는 영향 없음): 리포트 PDF 생성, 새 Critical/High 알림."""
    settings = get_settings()
    try:
        generate_report(db, job.id, settings)
    except Exception:
        log.exception("report step failed for scan %s", job.id)
        db.rollback()
    sent = notify_new_findings(settings, job.id, str(job.target.value), changes)
    if sent:
        audit(db, actor=SYSTEM_WORKER, action="notify.slack", object_type="scan_job", object_id=job.id, detail={"findings": sent})
        db.commit()


@celery_app.task(name="asm.report.generate")
def generate_report_task(job_id: int) -> str:
    """UI의 '리포트 다시 만들기'."""
    with session_scope() as db:
        report = generate_report(db, job_id, get_settings())
        return report.status if report else "missing"
