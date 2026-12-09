from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.models import AuditLog, ScanJob
from app.worker import progress
from app.worker.reaper import WORKER_LOST, reap_stale_scans


def _job(db, lab, status="running", started_ago=timedelta(minutes=10)) -> ScanJob:
    job = ScanJob(target_id=lab.id, profile="quick", status=status, started_at=datetime.now(UTC) - started_ago,
                  progress=progress.initial_progress("running"))  # fmt: skip
    db.add(job)
    db.commit()
    return job


def test_reaps_running_job_without_heartbeat(db, lab, fake_redis):
    job = _job(db, lab)
    state = progress.initial_progress("running")
    state["stages"]["naabu"]["status"] = "running"
    progress.write_progress(fake_redis, job.id, state)

    assert reap_stale_scans(db, fake_redis) == [job.id]
    db.refresh(job)
    assert job.status == "failed" and job.error == WORKER_LOST and job.finished_at
    assert job.progress["stages"]["naabu"]["status"] == "failed"
    assert job.progress["stages"]["persist"]["status"] == "skipped"
    assert progress.read_progress(fake_redis, job.id)["status"] == "failed"
    assert db.scalar(select(AuditLog.action).where(AuditLog.object_id == str(job.id))) == "scan.reaped"


def test_keeps_alive_recent_and_non_running_jobs(db, lab, fake_redis):
    alive = _job(db, lab)
    progress.heartbeat(fake_redis, alive.id)
    recent = _job(db, lab, started_ago=timedelta(seconds=30))
    queued = _job(db, lab, status="queued")
    assert reap_stale_scans(db, fake_redis) == []
    for j in (alive, recent, queued):
        db.refresh(j)
    assert (alive.status, recent.status, queued.status) == ("running", "running", "queued")


def test_cancel_check_heartbeats_and_reports_cancel(fake_redis):
    t = [0.0]
    check = progress.CancelCheck(fake_redis, 7, beat_every_s=15, clock=lambda: t[0])
    assert check() is False and progress.is_alive(fake_redis, 7)
    fake_redis.delete("asm:scan:7:alive")
    t[0] = 5
    check()
    assert not progress.is_alive(fake_redis, 7)  # 15초 간격으로만 갱신
    t[0] = 16
    check()
    assert progress.is_alive(fake_redis, 7)
    progress.request_cancel(fake_redis, 7)
    assert check() is True
