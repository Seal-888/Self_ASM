from datetime import datetime
from typing import Any

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import func, select

from app.api.deps import DB
from app.api.routes.assets import _host_summary_query, _summary
from app.api.schemas import HostSummary, Page
from app.core.security import Principal, Viewer
from app.models import Change, Finding, Host, ScanJob, Service, Target
from app.models._types import SEVERITIES
from app.services.visibility import ip_clause, restrict, target_clause

router = APIRouter(tags=["overview"])


class ChangeOut(BaseModel):
    id: int
    scan_job_id: int
    target_id: int | None = None
    target_value: str | None = None
    change_type: str
    ref_table: str
    ref_id: int
    detail: dict[str, Any]
    created_at: datetime


class Overview(BaseModel):
    hosts: int
    exposed_hosts: int
    open_ports: int
    open_findings: int
    findings_by_severity: dict[str, int]
    scans_by_status: dict[str, int]
    last_scan_at: datetime | None
    recent_changes: list[ChangeOut]
    top_hosts: list[HostSummary]


def _change_out(c: Change, target_id: int | None = None, target_value=None) -> ChangeOut:
    return ChangeOut(id=c.id, scan_job_id=c.scan_job_id, target_id=target_id, target_value=str(target_value) if target_value else None,
                     change_type=c.change_type, ref_table=c.ref_table, ref_id=c.ref_id, detail=c.detail,
                     created_at=c.created_at)  # fmt: skip


def _changes_select(principal: Principal):
    q = select(Change, Target.id, Target.value).join(ScanJob, ScanJob.id == Change.scan_job_id).join(Target, Target.id == ScanJob.target_id)
    return restrict(q, target_clause(principal, Target.value))


@router.get("/overview", response_model=Overview)
def overview(db: DB, principal: Viewer) -> Overview:
    """대시보드 요약. 팀 사용자에게는 팀 스코프 안의 숫자만 집계한다 (D-052)."""
    hosts_vis, targets_vis = ip_clause(principal, Host.ip), target_clause(principal, Target.value)
    open_findings = select(Finding.severity, func.count()).outerjoin(Host, Host.id == Finding.host_id).where(Finding.status == "open")
    by_sev = dict.fromkeys(SEVERITIES, 0) | dict(db.execute(restrict(open_findings, hosts_vis).group_by(Finding.severity)).all())
    top_q = _host_summary_query().where(Host.risk_score > 0).order_by(Host.risk_score.desc(), Host.ip).limit(10)
    top = db.execute(restrict(top_q, hosts_vis)).all()
    changes = db.execute(_changes_select(principal).order_by(Change.created_at.desc(), Change.id.desc()).limit(5)).all()
    open_svc = select(Service.id).join(Host, Host.id == Service.host_id).where(Service.state == "open")
    open_svc = restrict(open_svc, hosts_vis)
    scans = select(ScanJob.status, func.count()).join(Target, Target.id == ScanJob.target_id)
    return Overview(
        hosts=db.scalar(restrict(select(func.count(Host.id)), hosts_vis)) or 0,
        exposed_hosts=db.scalar(open_svc.with_only_columns(func.count(func.distinct(Service.host_id)))) or 0,
        open_ports=db.scalar(open_svc.with_only_columns(func.count(Service.id))) or 0,
        open_findings=sum(by_sev.values()),
        findings_by_severity=by_sev,
        scans_by_status=dict(db.execute(restrict(scans, targets_vis).group_by(ScanJob.status)).all()),
        last_scan_at=db.scalar(restrict(select(func.max(ScanJob.finished_at)).join(Target, Target.id == ScanJob.target_id), targets_vis)),
        recent_changes=[_change_out(*row) for row in changes],
        top_hosts=[HostSummary.model_validate(_summary(r)) for r in top],
    )


@router.get("/changes", response_model=Page[ChangeOut])
def list_changes(
    db: DB,
    principal: Viewer,
    scan_job_id: int | None = None,
    target_id: int | None = None,
    change_type: list[str] = Query(default=[]),
    ip: str | None = Query(None, max_length=64),
    severity: list[str] = Query(default=[], description="new_finding / resolved_finding의 심각도"),
    include_baseline: bool = Query(True, description="첫 스캔(기준선) 변화 포함"),
    since: datetime | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    q = _changes_select(principal)
    if scan_job_id is not None:
        q = q.where(Change.scan_job_id == scan_job_id)
    if target_id is not None:
        q = q.where(ScanJob.target_id == target_id)
    if change_type:
        q = q.where(Change.change_type.in_(change_type))
    if ip:
        q = q.where(Change.detail["ip"].astext == ip.strip())
    if severity:
        q = q.where(Change.detail["severity"].astext.in_(severity))
    if not include_baseline:
        q = q.where(Change.detail["baseline"].astext.is_distinct_from("true"))
    if since is not None:
        q = q.where(Change.created_at >= since)
    total = db.scalar(select(func.count()).select_from(q.with_only_columns(Change.id).subquery()))
    rows = db.execute(q.order_by(Change.created_at.desc(), Change.id.desc()).limit(limit).offset(offset)).all()
    return {"items": [_change_out(*r) for r in rows], "total": total, "limit": limit, "offset": offset}
