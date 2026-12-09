"""AWS 수집·Prowler 작업 생성과 실행 (worker와 API가 함께 쓴다)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.aws.collector import collect_account, dns_resolver
from app.aws.correlate import correlate
from app.aws.prowler import run_prowler, store_prowler
from app.aws.session import assume_role, caller_account, describe_error
from app.aws.store import COLLECTOR_ACTOR, apply_collection
from app.core.config import Settings
from app.models import AwsAccount, AwsJob
from app.services.audit import audit
from app.worker.persist import update_risk_scores

log = logging.getLogger(__name__)
ACTIVE = ("queued", "running")
SCHEDULER_ACTOR = "system:scheduler"
COLLECT_MAX = timedelta(hours=2)


class AwsJobError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def as_detail(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


def start_job(db: Session, account: AwsAccount, kind: str, *, actor: str, trigger: str = "manual",
              client_ip: str | None = None) -> AwsJob:  # fmt: skip
    from app.worker import dispatch

    if kind == "prowler" and not account.prowler_enabled:
        raise AwsJobError(409, "prowler_disabled", "이 계정은 Prowler 실행이 꺼져 있습니다.")
    db.execute(select(AwsAccount.id).where(AwsAccount.id == account.id).with_for_update())
    active = db.scalar(select(AwsJob.id).where(AwsJob.account_pk == account.id, AwsJob.kind == kind, AwsJob.status.in_(ACTIVE)))
    if active:
        raise AwsJobError(409, "aws_job_active", f"이 계정에 진행 중인 {kind} 작업(#{active})이 있습니다.")
    job = AwsJob(account_pk=account.id, kind=kind, trigger=trigger, requested_by=actor)
    db.add(job)
    db.flush()
    audit(db, actor=actor, action=f"aws.{kind}", object_type="aws_account", object_id=account.id,
          detail={"job_id": job.id, "account_id": account.account_id, "trigger": trigger}, client_ip=client_ip)  # fmt: skip
    db.commit()
    try:
        job.celery_task_id = dispatch.enqueue_aws(job.id, kind)
    except Exception as e:  # noqa: BLE001
        job.status, job.error = "failed", f"enqueue failed: {type(e).__name__}"
        db.commit()
        raise AwsJobError(503, "queue_unavailable", "작업 큐에 연결할 수 없습니다.") from e
    db.commit()
    return job


def _begin(db: Session, job_id: int) -> tuple[AwsJob, AwsAccount] | None:
    job = db.get(AwsJob, job_id, with_for_update=True)
    if job is None or job.status != "queued":
        return None
    job.status, job.started_at = "running", datetime.now(UTC)
    db.commit()
    return job, job.account


def _finish(db: Session, job: AwsJob, status: str, stats: dict[str, Any], error: str | None = None) -> str:
    job.status, job.stats, job.error, job.finished_at = status, stats, error, datetime.now(UTC)
    db.commit()
    return status


def _session(account: AwsAccount, settings: Settings):
    return assume_role(account.role_arn, account.external_id, sts_region=settings.aws_sts_region,
                       session_name=settings.aws_role_session_name, timeout_s=settings.aws_call_timeout_s)  # fmt: skip


def run_collect(db: Session, job_id: int, settings: Settings, *, session_factory=None, resolver=None) -> str:
    started = _begin(db, job_id)
    if started is None:
        return "skipped"
    job, account = started
    try:
        session = (session_factory or _session)(account, settings)
    except Exception as e:  # noqa: BLE001
        return _finish(db, job, "failed", {}, f"AssumeRole 실패: {describe_error(e)}")
    try:
        result = collect_account(session, account.account_id, account.regions,
                                 resolver=resolver or dns_resolver(settings.aws_dns_timeout_s),
                                 allow_private=settings.scan_allow_private, timeout_s=settings.aws_call_timeout_s)  # fmt: skip
        now = datetime.now(UTC)
        stats = apply_collection(db, account, job, result, settings, now)
        host_ids = stats.pop("_host_ids")
        rescore = correlate(db, host_ids, now) | set(host_ids)
        update_risk_scores(db, sorted(rescore))
        account.last_collected_at = now
        status = "partial" if result.errors else "succeeded"
        if not result.ok:
            status = "failed"
        return _finish(db, job, status, stats, "일부 서비스·리전 수집 실패" if result.errors else None)
    except Exception as e:  # noqa: BLE001
        log.exception("aws collect %s crashed", job_id)
        db.rollback()
        job = db.get(AwsJob, job_id)
        return _finish(db, job, "failed", {}, f"internal error: {type(e).__name__}")


def run_prowler_job(db: Session, job_id: int, settings: Settings, *, runner=None, should_cancel=None) -> str:
    started = _begin(db, job_id)
    if started is None:
        return "skipped"
    job, account = started
    try:
        findings = (runner or run_prowler)(settings, account, should_cancel)
    except Exception as e:  # noqa: BLE001 - 타임아웃, 권한 오류 등. 이 경우 기존 결과를 해결 처리하지 않는다
        return _finish(db, job, "failed", {}, str(e)[:1000])
    try:
        now = datetime.now(UTC)
        stats = store_prowler(db, account, findings, now, job.id)
        update_risk_scores(db, stats["hosts"])
        return _finish(db, job, "succeeded", stats)
    except Exception as e:  # noqa: BLE001
        log.exception("prowler store %s crashed", job_id)
        db.rollback()
        return _finish(db, db.get(AwsJob, job_id), "failed", {}, f"internal error: {type(e).__name__}")


def verify(account: AwsAccount, settings: Settings, *, session_factory=None) -> dict[str, Any]:
    """AssumeRole → GetCallerIdentity. 계정 ID가 일치해야 성공."""
    try:
        session = (session_factory or _session)(account, settings)
        actual = caller_account(session, sts_region=settings.aws_sts_region, timeout_s=settings.aws_call_timeout_s)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": describe_error(e)}
    if actual != account.account_id:
        return {"ok": False, "error": f"역할의 계정({actual})이 등록한 계정({account.account_id})과 다릅니다."}
    return {"ok": True, "account_id": actual}


def run_due_accounts(db: Session, settings: Settings, now: datetime | None = None) -> list[int]:
    """정기 수집 (Phase 3 스케줄러와 같은 방식). Prowler가 켜진 계정은 Prowler도 함께 실행한다."""
    from app.core.cron import CronError
    from app.worker.scheduler import compute_next_run

    now = now or datetime.now(UTC)
    due = db.scalars(select(AwsAccount).where(AwsAccount.schedule_enabled.is_(True), AwsAccount.next_run_at <= now)
                     .with_for_update(skip_locked=True)).all()  # fmt: skip
    started = []
    for a in due:
        try:
            a.next_run_at = compute_next_run(a.schedule_cron or "", settings, now)
        except CronError:
            a.schedule_enabled, a.next_run_at = False, None
            db.commit()
            continue
        db.commit()
        for kind in ("collect", "prowler") if a.prowler_enabled else ("collect",):
            try:
                started.append(start_job(db, a, kind, actor=SCHEDULER_ACTOR, trigger="schedule").id)
            except AwsJobError as e:
                log.warning("scheduled aws %s for account %s skipped: %s", kind, a.id, e.code)
                audit(db, actor=SCHEDULER_ACTOR, action="aws.schedule_skipped", object_type="aws_account", object_id=a.id,
                      detail={"kind": kind, "code": e.code})  # fmt: skip
                db.commit()
    return started


def reap_stale_jobs(db: Session, settings: Settings, now: datetime | None = None) -> list[int]:
    """워커가 죽어 running에 남은 AWS 작업을 실패로 정리한다 (최대 실행 시간 기준)."""
    now = now or datetime.now(UTC)
    limits = {"collect": COLLECT_MAX, "prowler": timedelta(seconds=settings.prowler_timeout_s) + timedelta(minutes=15)}
    reaped = []
    for job in db.scalars(select(AwsJob).where(AwsJob.status == "running")).all():
        if job.started_at and now - job.started_at > limits[job.kind]:
            job.status, job.error, job.finished_at = "failed", "worker_lost: 최대 실행 시간 초과", now
            audit(db, actor=COLLECTOR_ACTOR, action="aws.job_reaped", object_type="aws_job", object_id=job.id, detail={"kind": job.kind})
            reaped.append(job.id)
    db.commit()
    return reaped
