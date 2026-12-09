"""워커가 죽어서(컨테이너 재시작, OOM 등) running에 멈춘 스캔 잡을 failed로 정리한다.

실행 중인 잡은 CancelCheck가 15초마다 생존 키(TTL 90초)를 갱신한다. 키가 없는 running 잡은 처리 중인
워커가 없다는 뜻이다. acks_late로 재전달된 태스크는 status != queued라 건너뛰므로, 정리하지 않으면
대상에 새 스캔을 걸 수도, 대상을 지울 수도 없다.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from redis import Redis
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ScanJob
from app.services.audit import SYSTEM_WORKER, audit
from app.worker import progress

log = logging.getLogger(__name__)

# 시작 직후(첫 생존 신호 전)의 잡을 잘못 정리하지 않도록 여유를 둔다
GRACE = timedelta(seconds=progress.HEARTBEAT_TTL_S + 30)
WORKER_LOST = "worker_lost: 스캔을 처리하던 워커가 응답하지 않아 중단했습니다 (워커 재시작 등). 다시 실행하세요."


def reap_stale_scans(db: Session, redis: Redis, now: datetime | None = None) -> list[int]:
    now = now or datetime.now(UTC)
    candidates = db.scalars(
        select(ScanJob).where(ScanJob.status == "running", ScanJob.started_at < now - GRACE).with_for_update(skip_locked=True)
    ).all()
    reaped = []
    for job in candidates:
        if progress.is_alive(redis, job.id):
            continue
        state = progress.read_progress(redis, job.id) or dict(job.progress or progress.initial_progress())
        state["status"] = "failed"
        state["current_stage"] = None
        for entry in state.get("stages", {}).values():
            if entry.get("status") == "running":
                entry.update(status="failed", error="worker lost")
            elif entry.get("status") == "pending":
                entry["status"] = "skipped"
        progress.write_progress(redis, job.id, state)
        job.status, job.error, job.finished_at, job.progress = "failed", WORKER_LOST, now, state
        audit(db, actor=SYSTEM_WORKER, action="scan.reaped", object_type="scan_job", object_id=job.id,
              detail={"started_at": job.started_at.isoformat() if job.started_at else None})  # fmt: skip
        reaped.append(job.id)
    db.commit()
    if reaped:
        log.warning("reaped stale scans: %s", reaped)
    return reaped
