import ipaddress
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import Select, case, cast, func, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import selectinload

from app.api.deps import DB, ClientIP
from app.api.schemas import FindingOut, FindingPatch, HostDetail, HostSummary, Page, ServiceOut
from app.core.security import CurrentPrincipal
from app.models import Finding, Host, Service
from app.models._types import SEVERITY_RANK
from app.services.audit import audit
from app.worker.persist import Persister

router = APIRouter(tags=["assets"])

_SEV_RANK = case(*((Finding.severity == s, r) for s, r in SEVERITY_RANK.items()), else_=-1)
_RANK_SEV = {r: s for s, r in SEVERITY_RANK.items()}


def _ip_param(value: str | None):
    if value is None:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as e:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, {"code": "invalid_ip", "message": f"'{value}'은(는) IP가 아닙니다."}
        ) from e


def _not_found(what: str) -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": f"{what} not found"})


# ── hosts ──
def _host_summary_query() -> Select:
    open_ports = select(func.count(Service.id)).where(Service.host_id == Host.id, Service.state == "open").scalar_subquery()
    open_findings = select(func.count(Finding.id)).where(Finding.host_id == Host.id, Finding.status == "open").scalar_subquery()
    max_rank = select(func.max(_SEV_RANK)).where(Finding.host_id == Host.id, Finding.status == "open").scalar_subquery()
    return select(Host, open_ports.label("open_ports"), open_findings.label("open_findings"), max_rank.label("max_rank"))


def _summary(row) -> dict:
    host, open_ports, open_findings, max_rank = row
    return {
        "id": host.id, "ip": str(host.ip), "reverse_dns": host.reverse_dns, "risk_score": host.risk_score,
        "open_ports": open_ports or 0, "open_findings": open_findings or 0,
        "max_severity": _RANK_SEV.get(max_rank) if max_rank is not None else None,
        "first_seen": host.first_seen, "last_seen": host.last_seen,
    }  # fmt: skip


@router.get("/hosts", response_model=Page[HostSummary])
def list_hosts(
    db: DB,
    ip: str | None = None,
    cidr: str | None = Query(None, description="이 대역에 속한 호스트만"),
    min_risk: int = Query(0, ge=0, le=100),
    only_exposed: bool = Query(False, description="열린 포트가 있는 호스트만"),
    sort: Literal["risk", "ip", "last_seen"] = "risk",
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    q = _host_summary_query().where(Host.risk_score >= min_risk)
    if (addr := _ip_param(ip)) is not None:
        q = q.where(Host.ip == cast(str(addr), INET))
    if cidr:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, {"code": "invalid_cidr", "message": cidr}) from e
        q = q.where(Host.ip.op("<<=")(cast(str(net), INET)))
    if only_exposed:
        q = q.where(Host.services.any(Service.state == "open"))
    total = db.scalar(select(func.count()).select_from(q.with_only_columns(Host.id).subquery()))
    order = {"risk": (Host.risk_score.desc(), Host.ip), "ip": (Host.ip,), "last_seen": (Host.last_seen.desc(),)}[sort]
    rows = db.execute(q.order_by(*order).limit(limit).offset(offset)).all()
    return {"items": [_summary(r) for r in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/hosts/{host_id}", response_model=HostDetail)
def get_host(host_id: int, db: DB, include_closed: bool = False) -> dict:
    row = db.execute(_host_summary_query().where(Host.id == host_id)).first()
    if row is None:
        raise _not_found("host")
    sq = (
        select(Service)
        .where(Service.host_id == host_id)
        .options(selectinload(Service.web_endpoints), selectinload(Service.certificates))
        .order_by(Service.port)
    )
    if not include_closed:
        sq = sq.where(Service.state == "open")
    findings = db.scalars(select(Finding).where(Finding.host_id == host_id).order_by(_SEV_RANK.desc(), Finding.last_seen.desc())).all()
    ip = str(row[0].ip)
    return {
        **_summary(row),
        "services": [ServiceOut.model_validate(s) for s in db.scalars(sq)],
        "findings": [_finding_out(f, ip) for f in findings],
    }


# ── findings ──
def _finding_out(f: Finding, ip: str) -> FindingOut:
    return FindingOut.model_validate({**{c.name: getattr(f, c.name) for c in Finding.__table__.columns}, "ip": ip})


@router.get("/findings", response_model=Page[FindingOut])
def list_findings(
    db: DB,
    severity: list[str] = Query(default=[], description="복수 지정 가능: ?severity=critical&severity=high"),
    status_: list[str] = Query(default=[], alias="status"),
    source: list[str] = Query(default=[]),
    host_id: int | None = None,
    ip: str | None = None,
    rule_id: str | None = None,
    q: str | None = Query(None, max_length=200, description="제목 검색 (부분 일치)"),
    sort: Literal["severity", "last_seen", "first_seen", "ip"] = "severity",
    order: Literal["asc", "desc"] = "desc",
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    stmt = select(Finding, Host.ip).join(Host)
    if severity:
        stmt = stmt.where(Finding.severity.in_(severity))
    if status_:
        stmt = stmt.where(Finding.status.in_(status_))
    if source:
        stmt = stmt.where(Finding.source.in_(source))
    if host_id is not None:
        stmt = stmt.where(Finding.host_id == host_id)
    if (addr := _ip_param(ip)) is not None:
        stmt = stmt.where(Host.ip == cast(str(addr), INET))
    if rule_id:
        stmt = stmt.where(Finding.rule_id == rule_id)
    if q:
        stmt = stmt.where(Finding.title.ilike(f"%{q.replace('%', r'\%').replace('_', r'\_')}%", escape="\\"))
    total = db.scalar(select(func.count()).select_from(stmt.with_only_columns(Finding.id).subquery()))
    key = {"severity": _SEV_RANK, "last_seen": Finding.last_seen, "first_seen": Finding.first_seen, "ip": Host.ip}[sort]
    primary = key.desc() if order == "desc" else key.asc()
    rows = db.execute(
        stmt.order_by(primary, _SEV_RANK.desc(), Finding.last_seen.desc(), Finding.id.desc()).limit(limit).offset(offset)
    ).all()
    return {"items": [_finding_out(f, str(hip)) for f, hip in rows], "total": total, "limit": limit, "offset": offset}


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(finding_id: int, body: FindingPatch, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> FindingOut:
    finding = db.get(Finding, finding_id, with_for_update=True)
    if finding is None:
        raise _not_found("finding")
    before = finding.status
    finding.status = body.status
    finding.status_note = body.note
    audit(db, actor=principal.subject, action="finding.status", object_type="finding", object_id=finding.id,
          detail={"from": before, "to": body.status, "note": body.note}, client_ip=ip)  # fmt: skip
    db.flush()
    Persister(db, 0, finding.last_seen).update_risk_scores([finding.host_id])  # 위험 점수는 open finding 기준
    db.commit()
    host_ip = db.scalar(select(Host.ip).where(Host.id == finding.host_id))
    return _finding_out(finding, str(host_ip))
