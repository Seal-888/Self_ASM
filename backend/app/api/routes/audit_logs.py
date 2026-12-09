"""감사 로그 조회 (admin 전용, Phase 5)."""

from dataclasses import dataclass
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Select, func, select

from app.api.deps import DB
from app.api.schemas import AuditLogOut, Page
from app.core.security import Admin, require_role
from app.models import AuditLog

router = APIRouter(tags=["audit"], dependencies=[require_role("admin")])


@dataclass
class AuditFilter:
    actor: str | None
    action: str | None
    object_type: str | None
    object_id: str | None
    since: datetime | None
    until: datetime | None


def audit_filter(
    actor: str | None = Query(None, max_length=200, description="정확히 일치"),
    action: str | None = Query(None, max_length=64, description="접두어 일치 (예: scan. → scan.create, scan.cancel)"),
    object_type: str | None = Query(None, max_length=64),
    object_id: str | None = Query(None, max_length=64),
    since: datetime | None = None,
    until: datetime | None = None,
) -> AuditFilter:
    return AuditFilter(actor, action, object_type, object_id, since, until)


def audit_select(f: AuditFilter) -> Select:
    q = select(AuditLog)
    if f.actor:
        q = q.where(AuditLog.actor == f.actor)
    if f.action:
        q = q.where(AuditLog.action.startswith(f.action, autoescape=True))
    if f.object_type:
        q = q.where(AuditLog.object_type == f.object_type)
    if f.object_id:
        q = q.where(AuditLog.object_id == f.object_id)
    if f.since is not None:
        q = q.where(AuditLog.created_at >= f.since)
    if f.until is not None:
        q = q.where(AuditLog.created_at < f.until)
    return q.order_by(AuditLog.id.desc())


@router.get("/audit-logs", response_model=Page[AuditLogOut])
def list_audit_logs(
    db: DB,
    principal: Admin,
    f: Annotated[AuditFilter, Depends(audit_filter)],
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    q = audit_select(f)
    total = db.scalar(select(func.count()).select_from(q.order_by(None).subquery()))
    return {"items": db.scalars(q.limit(limit).offset(offset)).all(), "total": total, "limit": limit, "offset": offset}


@router.get("/audit-logs/facets", response_model=dict[str, list[str]])
def audit_facets(db: DB, principal: Admin) -> dict[str, list[str]]:
    """필터 드롭다운용: 기록된 action / object_type 값 목록."""
    return {
        "actions": list(db.scalars(select(AuditLog.action).distinct().order_by(AuditLog.action))),
        "object_types": list(db.scalars(select(AuditLog.object_type).distinct().order_by(AuditLog.object_type))),
    }
