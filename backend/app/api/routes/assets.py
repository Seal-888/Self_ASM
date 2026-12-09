import ipaddress
from dataclasses import dataclass
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import Select, case, cast, func, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import selectinload

from app.api.deps import DB, ClientIP
from app.api.schemas import FindingOut, FindingPatch, HostDetail, HostSummary, Page, ServiceOut
from app.aws.correlate import host_exposures
from app.core.security import Operator, Principal, Viewer
from app.models import AwsResource, AwsResourceIp, Finding, Host, Service
from app.models._types import SEVERITY_RANK
from app.services.audit import audit
from app.services.aws_refs import refs_by_id, refs_by_ip
from app.services.visibility import ip_clause, restrict
from app.worker.persist import update_risk_scores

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


def _summary(row, aws: dict[str, list[dict]] | None = None) -> dict:
    host, open_ports, open_findings, max_rank = row
    return {
        "id": host.id, "ip": str(host.ip), "reverse_dns": host.reverse_dns, "risk_score": host.risk_score,
        "open_ports": open_ports or 0, "open_findings": open_findings or 0,
        "max_severity": _RANK_SEV.get(max_rank) if max_rank is not None else None,
        "first_seen": host.first_seen, "last_seen": host.last_seen, "aws": (aws or {}).get(str(host.ip), []),
    }  # fmt: skip


def summaries(db, rows) -> list[dict]:
    aws = refs_by_ip(db, [str(r[0].ip) for r in rows])
    return [_summary(r, aws) for r in rows]


@dataclass
class HostFilter:
    ip: str | None
    cidr: str | None
    min_risk: int
    only_exposed: bool
    sort: str
    aws_account_pk: int | None = None
    aws_type: str | None = None
    aws: bool | None = None


def host_filter(
    ip: str | None = None,
    cidr: str | None = Query(None, description="이 대역에 속한 호스트만"),
    min_risk: int = Query(0, ge=0, le=100),
    only_exposed: bool = Query(False, description="열린 포트가 있는 호스트만"),
    sort: Literal["risk", "ip", "last_seen"] = "risk",
    aws_account_pk: int | None = Query(None, description="이 AWS 계정(등록 id)의 리소스에 연결된 호스트만"),
    aws_type: str | None = Query(None, max_length=32, description="AWS 리소스 유형 (ec2_instance, eip, elbv2, ...)"),
    aws: bool | None = Query(None, description="true: AWS 리소스에 연결된 호스트만, false: 연결 안 된 호스트만"),
) -> HostFilter:
    return HostFilter(ip, cidr, min_risk, only_exposed, sort, aws_account_pk, aws_type, aws)


def hosts_select(f: HostFilter, principal: Principal) -> Select:
    """목록 API와 CSV 내보내기가 같은 필터·정렬을 쓴다. 팀 스코프 밖 호스트는 제외 (D-052)."""
    q = restrict(_host_summary_query().where(Host.risk_score >= f.min_risk), ip_clause(principal, Host.ip))
    if (addr := _ip_param(f.ip)) is not None:
        q = q.where(Host.ip == cast(str(addr), INET))
    if f.cidr:
        try:
            net = ipaddress.ip_network(f.cidr.strip(), strict=False)
        except ValueError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, {"code": "invalid_cidr", "message": f.cidr}) from e
        q = q.where(Host.ip.op("<<=")(cast(str(net), INET)))
    if f.only_exposed:
        q = q.where(Host.services.any(Service.state == "open"))
    if f.aws is not None or f.aws_account_pk is not None or f.aws_type:
        linked = select(AwsResourceIp.id).join(AwsResource).where(AwsResourceIp.ip == Host.ip, AwsResource.active)
        if f.aws_account_pk is not None:
            linked = linked.where(AwsResource.account_pk == f.aws_account_pk)
        if f.aws_type:
            linked = linked.where(AwsResource.resource_type == f.aws_type)
        q = q.where(~linked.exists() if f.aws is False else linked.exists())
    order = {"risk": (Host.risk_score.desc(), Host.ip), "ip": (Host.ip,), "last_seen": (Host.last_seen.desc(),)}[f.sort]
    return q.order_by(*order)


@router.get("/hosts", response_model=Page[HostSummary])
def list_hosts(
    db: DB,
    principal: Viewer,
    f: Annotated[HostFilter, Depends(host_filter)],
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    q = hosts_select(f, principal)
    total = db.scalar(select(func.count()).select_from(q.order_by(None).with_only_columns(Host.id).subquery()))
    rows = db.execute(q.limit(limit).offset(offset)).all()
    return {"items": summaries(db, rows), "total": total, "limit": limit, "offset": offset}


@router.get("/hosts/{host_id}", response_model=HostDetail)
def get_host(host_id: int, db: DB, principal: Viewer, include_closed: bool = False) -> dict:
    row = db.execute(restrict(_host_summary_query().where(Host.id == host_id), ip_clause(principal, Host.ip))).first()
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
    resources = refs_by_id(db, [f.resource_id for f in findings if f.resource_id])
    return {
        **summaries(db, [row])[0],
        "services": [ServiceOut.model_validate(s) for s in db.scalars(sq)],
        "findings": [_finding_out(f, ip, resources.get(f.resource_id)) for f in findings],
        "aws_exposures": _exposures(db, host_id),
    }


def _exposures(db, host_id: int) -> list[dict]:
    """SG 인터넷 개방 규칙과 스캔 결과의 대조 (D-045). 판정은 상관 분석이 만든 aws finding과 같다."""
    exp = host_exposures(db, [host_id]).get(host_id)
    if exp is None:
        return []
    states = dict(db.execute(select(Service.port, Service.state).where(Service.host_id == host_id, Service.protocol == "tcp")).all())
    out = []
    for port, rules in sorted(exp[1].ports.items()):
        st = states.get(port)
        out.append({"port": port, "verdict": "confirmed" if st == "open" else "potential",
                    "scan_state": st if st in ("open", "closed") else "unverified", "rules": rules})  # fmt: skip
    for w in exp[1].wide:
        opened = [p for p, st in states.items() if st == "open" and w["from_port"] <= p <= w["to_port"]]
        out.append({"port": None, "verdict": "confirmed" if opened else "potential", "scan_state": None, "rules": [w]})
    return out


# ── findings ──
def _finding_out(f: Finding, ip: str | None, resource: dict | None = None) -> FindingOut:
    cols = {c.name: getattr(f, c.name) for c in Finding.__table__.columns}
    return FindingOut.model_validate({**cols, "ip": ip, "resource": resource})


def finding_rows_out(db, rows) -> list[FindingOut]:
    """(Finding, host_ip|None) 행 → 응답. 리소스 요약은 한 번에 조회."""
    resources = refs_by_id(db, [f.resource_id for f, _ in rows if f.resource_id])
    return [_finding_out(f, str(hip) if hip is not None else None, resources.get(f.resource_id)) for f, hip in rows]


@dataclass
class FindingFilter:
    severity: list[str]
    status: list[str]
    source: list[str]
    host_id: int | None
    ip: str | None
    rule_id: str | None
    q: str | None
    sort: str
    order: str
    resource_id: int | None = None
    aws_account_pk: int | None = None


def finding_filter(
    severity: list[str] = Query(default=[], description="복수 지정 가능: ?severity=critical&severity=high"),
    status_: list[str] = Query(default=[], alias="status"),
    source: list[str] = Query(default=[]),
    host_id: int | None = None,
    ip: str | None = None,
    rule_id: str | None = None,
    q: str | None = Query(None, max_length=200, description="제목 검색 (부분 일치)"),
    sort: Literal["severity", "last_seen", "first_seen", "ip"] = "severity",
    order: Literal["asc", "desc"] = "desc",
    resource_id: int | None = None,
    aws_account_pk: int | None = Query(None, description="이 AWS 계정 리소스에 붙은 finding만 (Prowler 등)"),
) -> FindingFilter:
    return FindingFilter(severity, status_, source, host_id, ip, rule_id, q, sort, order, resource_id, aws_account_pk)


def findings_select(f: FindingFilter, principal: Principal) -> Select:
    # Prowler finding은 호스트 없이 AWS 리소스에만 붙을 수 있다 (D-046) → outer join.
    # 팀 사용자에게는 호스트가 팀 스코프 안인 finding만 보인다 (호스트 없는 AWS finding은 admin 전용, D-052).
    stmt = select(Finding, Host.ip).outerjoin(Host, Host.id == Finding.host_id)
    stmt = restrict(stmt, ip_clause(principal, Host.ip))
    if f.severity:
        stmt = stmt.where(Finding.severity.in_(f.severity))
    if f.status:
        stmt = stmt.where(Finding.status.in_(f.status))
    if f.source:
        stmt = stmt.where(Finding.source.in_(f.source))
    if f.host_id is not None:
        stmt = stmt.where(Finding.host_id == f.host_id)
    if (addr := _ip_param(f.ip)) is not None:
        stmt = stmt.where(Host.ip == cast(str(addr), INET))
    if f.rule_id:
        stmt = stmt.where(Finding.rule_id == f.rule_id)
    if f.resource_id is not None:
        stmt = stmt.where(Finding.resource_id == f.resource_id)
    if f.aws_account_pk is not None:
        stmt = stmt.where(Finding.resource_id.in_(select(AwsResource.id).where(AwsResource.account_pk == f.aws_account_pk)))
    if f.q:
        stmt = stmt.where(Finding.title.ilike(f"%{f.q.replace('%', r'\%').replace('_', r'\_')}%", escape="\\"))
    key = {"severity": _SEV_RANK, "last_seen": Finding.last_seen, "first_seen": Finding.first_seen, "ip": Host.ip}[f.sort]
    primary = key.desc() if f.order == "desc" else key.asc()
    if f.sort == "ip":
        primary = primary.nulls_last()
    return stmt.order_by(primary, _SEV_RANK.desc(), Finding.last_seen.desc(), Finding.id.desc())


@router.get("/findings", response_model=Page[FindingOut])
def list_findings(
    db: DB,
    principal: Viewer,
    f: Annotated[FindingFilter, Depends(finding_filter)],
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    stmt = findings_select(f, principal)
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).with_only_columns(Finding.id).subquery()))
    rows = db.execute(stmt.limit(limit).offset(offset)).all()
    return {"items": finding_rows_out(db, rows), "total": total, "limit": limit, "offset": offset}


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(finding_id: int, body: FindingPatch, db: DB, principal: Operator, ip: ClientIP) -> FindingOut:
    visible = restrict(select(Finding.id).outerjoin(Host, Host.id == Finding.host_id).where(Finding.id == finding_id),
                       ip_clause(principal, Host.ip))  # fmt: skip
    finding = db.get(Finding, finding_id, with_for_update=True) if db.scalar(visible) is not None else None
    if finding is None:
        raise _not_found("finding")
    before = finding.status
    finding.status = body.status
    finding.status_note = body.note
    audit(db, actor=principal.subject, action="finding.status", object_type="finding", object_id=finding.id,
          detail={"from": before, "to": body.status, "note": body.note}, client_ip=ip)  # fmt: skip
    db.flush()
    if finding.host_id is not None:
        update_risk_scores(db, [finding.host_id])  # 위험 점수는 open finding 기준
    db.commit()
    host_ip = db.scalar(select(Host.ip).where(Host.id == finding.host_id)) if finding.host_id is not None else None
    return finding_rows_out(db, [(finding, host_ip)])[0]
