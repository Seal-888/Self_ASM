"""스캔 요청 생성. API(사용자 요청)와 스케줄러(정기 스캔)가 같은 검사를 거치도록 한 곳에 둔다."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.scope import IPNetwork, TargetValidationError, evaluate_scope, parse_target, validate_target
from app.models import ScanJob, Target
from app.models.scan import ACTIVE_STATUSES
from app.services.audit import audit

log = logging.getLogger(__name__)


class ScanRequestError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def as_detail(self) -> dict:
        return {"code": self.code, "message": self.message}


def check_target_value(db: Session, value: str, settings: Settings) -> IPNetwork:
    """형식 → 정책(대역 크기, 비공인 대역) → 스코프. 실패 시 ScanRequestError(422)."""
    try:
        net = parse_target(value)
        validate_target(net, max_ipv4_prefix=settings.scan_max_ipv4_prefix, max_ipv6_prefix=settings.scan_max_ipv6_prefix,
                        allow_private=settings.scan_allow_private)  # fmt: skip
    except TargetValidationError as e:
        raise ScanRequestError(422, e.code, e.message) from e
    from app.worker.pipeline import load_scope_rules

    decision = evaluate_scope(net, load_scope_rules(db))
    if not decision.allowed:
        d = decision.as_detail()
        raise ScanRequestError(422, d["code"], d["message"])
    return net


def start_scan(db: Session, redis, target: Target, profile: str, *, actor: str, settings: Settings,
               client_ip: str | None = None, trigger: str = "manual") -> ScanJob:  # fmt: skip
    from app.worker import dispatch, progress  # 순환 import 방지

    # 등록 이후 스코프가 바뀌었을 수 있으므로 요청 시점에 다시 검사한다
    check_target_value(db, str(target.value), settings)
    # 같은 대상의 동시 스캔 방지 (대상 행 잠금으로 경쟁 상태 차단)
    db.execute(select(Target.id).where(Target.id == target.id).with_for_update())
    active = db.scalar(select(ScanJob.id).where(ScanJob.target_id == target.id, ScanJob.status.in_(ACTIVE_STATUSES)))
    if active:
        raise ScanRequestError(409, "scan_active", f"이미 진행 중인 스캔이 있습니다 (id={active}).")

    job = ScanJob(target_id=target.id, profile=profile, status="queued", requested_by=actor, progress=progress.initial_progress())
    db.add(job)
    db.flush()
    audit(db, actor=actor, action="scan.create", object_type="scan_job", object_id=job.id,
          detail={"target": str(target.value), "profile": profile, "trigger": trigger}, client_ip=client_ip)  # fmt: skip
    db.commit()

    try:
        job.celery_task_id = dispatch.enqueue_scan(job.id)
    except Exception as e:
        log.exception("enqueue failed for scan %s", job.id)
        job.status, job.error, job.finished_at = "failed", "queue unavailable", datetime.now(UTC)
        db.commit()
        raise ScanRequestError(503, "queue_unavailable", "작업 큐에 연결할 수 없습니다.") from e
    progress.write_progress(redis, job.id, progress.initial_progress())
    db.commit()
    db.refresh(job)
    return job
