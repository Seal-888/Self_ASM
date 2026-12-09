from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select

from app.api.deps import DB, AppSettings, ClientIP
from app.api.schemas import Page, TargetIn, TargetOut
from app.core.config import Settings
from app.core.scope import IPNetwork, TargetValidationError, evaluate_scope, parse_target, validate_target
from app.core.security import CurrentPrincipal
from app.models import ScanJob, Target
from app.models.scan import ACTIVE_STATUSES
from app.services.audit import audit
from app.worker.pipeline import load_scope_rules

router = APIRouter(prefix="/targets", tags=["targets"])


def check_target(db, value: str, settings: Settings) -> IPNetwork:
    """API 1차 검사: 형식 → 정책(대역 크기, 비공인 대역) → 스코프. 실패 시 422 + {code, message}."""
    try:
        net = parse_target(value)
        validate_target(
            net,
            max_ipv4_prefix=settings.scan_max_ipv4_prefix,
            max_ipv6_prefix=settings.scan_max_ipv6_prefix,
            allow_private=settings.scan_allow_private,
        )
    except TargetValidationError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, e.as_detail()) from e
    decision = evaluate_scope(net, load_scope_rules(db))
    if not decision.allowed:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, decision.as_detail())
    return net


@router.post("", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
def create_target(body: TargetIn, db: DB, settings: AppSettings, principal: CurrentPrincipal, ip: ClientIP) -> Target:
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
def list_targets(db: DB, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    total = db.scalar(select(func.count(Target.id)))
    items = db.scalars(select(Target).order_by(Target.id.desc()).limit(limit).offset(offset)).all()
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/{target_id}", response_model=TargetOut)
def get_target(target_id: int, db: DB) -> Target:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": "target not found"})
    return target


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: int, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> Response:
    target = get_target(target_id, db)
    active = db.scalar(select(ScanJob.id).where(ScanJob.target_id == target_id, ScanJob.status.in_(ACTIVE_STATUSES)))
    if active:
        raise HTTPException(status.HTTP_409_CONFLICT, {"code": "scan_active", "message": f"진행 중인 스캔이 있습니다 (id={active})."})
    value = str(target.value)
    db.delete(target)
    audit(db, actor=principal.subject, action="target.delete", object_type="target", object_id=target_id,
          detail={"value": value}, client_ip=ip)  # fmt: skip
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
