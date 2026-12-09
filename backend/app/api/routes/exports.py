"""CSV 내보내기. 목록 API와 같은 필터·정렬(hosts_select / findings_select)을 쓴다."""

import csv
import io
import json
from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from app.api.deps import DB, ClientIP
from app.api.routes.assets import FindingFilter, HostFilter, finding_filter, findings_select, host_filter, hosts_select, summaries
from app.api.routes.audit_logs import AuditFilter, audit_filter, audit_select
from app.core.security import Admin, Viewer
from app.models import AwsResource, Service
from app.services.audit import audit

router = APIRouter(prefix="/export", tags=["export"])

MAX_ROWS = 100_000
# 스프레드시트가 수식으로 해석하는 시작 문자 (CSV injection 방지: 앞에 '를 붙인다)
_FORMULA_PREFIX = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, datetime):
        return v.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    if isinstance(v, (list, tuple)):
        v = "; ".join(map(str, v))
    s = str(v)
    return "'" + s if s.startswith(_FORMULA_PREFIX) else s


def csv_stream(header: list[str], rows: Iterable[list]) -> Iterator[str]:
    buf = io.StringIO()
    w = csv.writer(buf)
    yield "﻿"  # Excel이 UTF-8(한글)로 인식하도록 BOM
    w.writerow(header)
    for row in rows:
        w.writerow([safe_cell(c) for c in row])
        if buf.tell() > 64 * 1024:
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate()
    yield buf.getvalue()


def _download(name: str, body: Iterator[str]) -> StreamingResponse:
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return StreamingResponse(body, media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="asm-{name}-{stamp}.csv"'})  # fmt: skip


@router.get("/findings.csv", response_class=StreamingResponse, responses={200: {"content": {"text/csv": {}}}})
def export_findings(db: DB, f: Annotated[FindingFilter, Depends(finding_filter)], principal: Viewer, ip: ClientIP):
    rows = db.execute(findings_select(f, principal).limit(MAX_ROWS)).all()
    audit(db, actor=principal.subject, action="export.findings", object_type="finding", detail={"rows": len(rows)}, client_ip=ip)
    db.commit()
    arns = dict(db.execute(select(AwsResource.id, AwsResource.arn)
                           .where(AwsResource.id.in_({fi.resource_id for fi, _ in rows if fi.resource_id}))).all())  # fmt: skip
    header = ["id", "severity", "status", "title", "ip", "port", "source", "rule_id", "aws_resource", "first_seen", "last_seen",
              "status_note"]  # fmt: skip
    data = ([fi.id, fi.severity, fi.status, fi.title, str(hip) if hip is not None else "", fi.port, fi.source, fi.rule_id,
             arns.get(fi.resource_id), fi.first_seen, fi.last_seen, fi.status_note] for fi, hip in rows)  # fmt: skip
    return _download("findings", csv_stream(header, data))


@router.get("/hosts.csv", response_class=StreamingResponse, responses={200: {"content": {"text/csv": {}}}})
def export_hosts(db: DB, f: Annotated[HostFilter, Depends(host_filter)], principal: Viewer, ip: ClientIP):
    rows = summaries(db, db.execute(hosts_select(f, principal).limit(MAX_ROWS)).all())
    ports: dict[int, list[str]] = defaultdict(list)
    if rows:
        svc = db.execute(
            select(Service.host_id, Service.port, Service.protocol, Service.service, Service.product, Service.version)
            .where(Service.host_id.in_([r["id"] for r in rows]), Service.state == "open")
            .order_by(Service.port)
        )
        for hid, port, proto, name, product, version in svc:
            desc = " ".join(filter(None, (name, product, version)))
            ports[hid].append(f"{port}/{proto}" + (f" {desc}" if desc else ""))
    audit(db, actor=principal.subject, action="export.hosts", object_type="host", detail={"rows": len(rows)}, client_ip=ip)
    db.commit()
    header = ["ip", "risk_score", "max_severity", "open_ports", "open_findings", "services", "aws_resources", "first_seen", "last_seen"]
    data = ([r["ip"], r["risk_score"], r["max_severity"], r["open_ports"], r["open_findings"], ports[r["id"]],
             [f"{a['account_id']}/{a['region']}/{a['resource_type']}:{a['name'] or a['arn']}" for a in r["aws"]],
             r["first_seen"], r["last_seen"]] for r in rows)  # fmt: skip
    return _download("assets", csv_stream(header, data))


@router.get("/audit.csv", response_class=StreamingResponse, responses={200: {"content": {"text/csv": {}}}})
def export_audit(db: DB, f: Annotated[AuditFilter, Depends(audit_filter)], principal: Admin, ip: ClientIP):
    """감사 로그 CSV (admin). 내보내기 자체도 감사 로그에 남는다."""
    rows = db.scalars(audit_select(f).limit(MAX_ROWS)).all()
    audit(db, actor=principal.subject, action="export.audit", object_type="audit_log", detail={"rows": len(rows)}, client_ip=ip)
    db.commit()
    header = ["id", "created_at", "actor", "action", "object_type", "object_id", "client_ip", "detail"]
    body = ([r.id, r.created_at, r.actor, r.action, r.object_type, r.object_id, r.client_ip,
             json.dumps(r.detail, ensure_ascii=False, sort_keys=True)] for r in rows)  # fmt: skip
    return _download("audit", csv_stream(header, body))
