from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select

from app.api.deps import DB, AppSettings, ClientIP
from app.api.schemas import Page, ScheduleIn, SchedulePreview, TargetIn, TargetOut
from app.core.config import Settings
from app.core.cron import CronError, next_runs
from app.core.cron import validate as validate_cron
from app.core.scope import IPNetwork
from app.core.security import Admin, Principal, Viewer, require_role
from app.models import ScanJob, Target
from app.models.scan import ACTIVE_STATUSES
from app.services.audit import audit
from app.services.scan_requests import ScanRequestError, check_target_value
from app.services.visibility import restrict, target_clause
from app.worker.scheduler import compute_next_run

router = APIRouter(prefix="/targets", tags=["targets"])


def check_target(db, value: str, settings: Settings) -> IPNetwork:
    """API 1차 검사 (app/services/scan_requests.py). 실패 시 422 + {code, message}."""
    try:
        return check_target_value(db, value, settings)
    except ScanRequestError as e:
        raise HTTPException(e.status, e.as_detail()) from e


@router.post("", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
def create_target(body: TargetIn, db: DB, settings: AppSettings, principal: Admin, ip: ClientIP) -> Target:
    net = check_target(db, body.value, settings)
    if db.scalar(select(Target.id).where(Target.value == str(net))):
        raise HTTPException(status.HTTP_409_CONFLICT, {"code": "duplicate", "message": f"{net}은(는) 이미 등록된 대상입니다."})
    target = Target(value=str(net), label=body.label, tags=body.tags, created_by=principal.subject)
    db.add(target)
    db.flush()
    audit(db, actor=principal.subject, action="target.create", object_type="target", object_id=target.id,
          detail={"value": str(net)}, client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(target)
    return target


@router.get("", response_model=Page[TargetOut])
def list_targets(db: DB, principal: Viewer, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    vis = target_clause(principal, Target.value)
    total = db.scalar(restrict(select(func.count(Target.id)), vis))
    items = db.scalars(restrict(select(Target), vis).order_by(Target.id.desc()).limit(limit).offset(offset)).all()
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/{target_id}", response_model=TargetOut)
def get_target(target_id: int, db: DB, principal: Viewer) -> Target:
    return visible_target(db, principal, target_id)


def visible_target(db, principal: Principal, target_id: int, *, for_update: bool = False) -> Target:
    """팀 스코프 밖이면 존재하지 않는 것처럼 404 (D-052)."""
    q = restrict(select(Target).where(Target.id == target_id), target_clause(principal, Target.value))
    target = db.scalar(q.with_for_update() if for_update else q)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": "target not found"})
    return target


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: int, db: DB, principal: Admin, ip: ClientIP) -> Response:
    target = visible_target(db, principal, target_id)
    active = db.scalar(select(ScanJob.id).where(ScanJob.target_id == target_id, ScanJob.status.in_(ACTIVE_STATUSES)))
    if active:
        raise HTTPException(status.HTTP_409_CONFLICT, {"code": "scan_active", "message": f"진행 중인 스캔이 있습니다 (id={active})."})
    value = str(target.value)
    db.delete(target)
    audit(db, actor=principal.subject, action="target.delete", object_type="target", object_id=target_id,
          detail={"value": value}, client_ip=ip)  # fmt: skip
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ── 정기 스캔 ──
@router.put("/{target_id}/schedule", response_model=TargetOut)
def set_schedule(target_id: int, body: ScheduleIn, db: DB, settings: AppSettings, principal: Admin, ip: ClientIP) -> Target:
    """cron은 SCHEDULE_TIMEZONE 기준. 1시간보다 잦은 식은 거부(schedule_too_frequent)."""
    target = visible_target(db, principal, target_id, for_update=True)
    cron = (body.cron or "").strip() or None
    if body.enabled and not cron:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, {"code": "cron_required", "message": "정기 스캔을 켜려면 cron이 필요합니다."}
        )
    if cron:
        try:
            cron = validate_cron(cron, settings.schedule_timezone).expr
        except CronError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, {"code": e.code, "message": e.message}) from e
    if body.enabled:
        # 스케줄을 켤 때 스코프를 미리 확인해, 실행 시점까지 기다리지 않고 바로 알린다
        check_target(db, str(target.value), settings)
    before = {"enabled": target.schedule_enabled, "cron": target.schedule_cron, "profile": target.schedule_profile}
    target.schedule_enabled, target.schedule_cron, target.schedule_profile = body.enabled, cron, body.profile
    target.next_run_at = compute_next_run(cron, settings) if body.enabled and cron else None
    target.last_schedule_error = None
    audit(db, actor=principal.subject, action="target.schedule", object_type="target", object_id=target.id,
          detail={"from": before, "to": {"enabled": body.enabled, "cron": cron, "profile": body.profile}}, client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(target)
    return target


schedule_router = APIRouter(tags=["targets"])


@schedule_router.get("/schedule/preview", response_model=SchedulePreview, dependencies=[require_role("viewer")])
def preview_schedule(settings: AppSettings, cron: str = Query(max_length=100), count: int = Query(5, ge=1, le=20)) -> SchedulePreview:
    """cron 식 검증 + 다음 실행 시각 미리보기 (UI 입력 도움)."""
    try:
        parsed = validate_cron(cron, settings.schedule_timezone)
        runs = next_runs(parsed, datetime.now(UTC), settings.schedule_timezone, count=count)
    except CronError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, {"code": e.code, "message": e.message}) from e
    return SchedulePreview(cron=parsed.expr, timezone=settings.schedule_timezone, next_runs=runs)
