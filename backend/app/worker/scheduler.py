"""정기 스캔: beat가 1분마다 tick을 실행하고, next_run_at이 지난 대상에 스캔을 만든다.

대상별 cron을 Celery beat 스케줄에 직접 등록하지 않는 이유: beat 스케줄은 프로세스 시작 시 고정이라
UI에서 바꾼 cron을 반영하려면 재시작이나 별도 DB 스케줄러(django-celery-beat 등)가 필요하다.
"매분 tick + 대상 테이블의 next_run_at"이면 설정 변경이 즉시 반영되고, 여러 beat가 돌아도 행 잠금으로 중복 실행이 없다.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.cron import CronError, next_runs
from app.models import Target
from app.services.audit import audit
from app.services.scan_requests import ScanRequestError, start_scan

log = logging.getLogger(__name__)
SCHEDULER_ACTOR = "system:scheduler"


def compute_next_run(cron: str, settings: Settings, now: datetime | None = None) -> datetime:
    return next_runs(cron, now or datetime.now(UTC), settings.schedule_timezone)[0]


def run_due(db: Session, redis, settings: Settings, now: datetime | None = None) -> list[int]:
    now = now or datetime.now(UTC)
    due = db.scalars(
        select(Target)
        .where(Target.schedule_enabled.is_(True), Target.next_run_at <= now)
        .order_by(Target.next_run_at)
        .with_for_update(skip_locked=True)
    ).all()
    started: list[int] = []
    for t in due:
        t.last_scheduled_at = now
        try:
            # 놓친 실행(워커 정지 등)은 몰아서 돌리지 않고 다음 시각부터 이어간다
            t.next_run_at = compute_next_run(t.schedule_cron or "", settings, now)
        except CronError as e:
            t.schedule_enabled, t.next_run_at, t.last_schedule_error = False, None, f"{e.code}: {e.message}"
            db.commit()
            continue
        try:
            job = start_scan(db, redis, t, t.schedule_profile, actor=SCHEDULER_ACTOR, settings=settings, trigger="schedule")
        except ScanRequestError as e:
            # 스코프에서 빠졌거나 이전 스캔이 아직 진행 중이면 이번 회차는 건너뛴다 (다음 회차는 그대로)
            t.last_schedule_error = f"{e.code}: {e.message}"
            audit(db, actor=SCHEDULER_ACTOR, action="scan.schedule_skipped", object_type="target", object_id=t.id,
                  detail={"code": e.code, "message": e.message})  # fmt: skip
            db.commit()
            log.warning("scheduled scan for target %s skipped: %s", t.id, e.code)
            continue
        t.last_schedule_error = None
        db.commit()
        started.append(job.id)
    db.commit()
    return started
