"""스캔 결과 저장. 같은 host/port/finding은 upsert하고 last_seen을 갱신한다."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime
from typing import Any

from sqlalchemy import case, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core import risk
from app.models import Certificate, Finding, Host, ScanSnapshot, Service, WebEndpoint
from app.models._types import SEVERITY_RANK
from app.scanners.base import IPAddress, ScanContext, StageResult


def finding_fingerprint(ip: IPAddress, port: int | None, source: str, rule_id: str, dedupe_key: str) -> str:
    raw = f"{ip}|{port or ''}|{source}|{rule_id}|{dedupe_key}"
    return hashlib.sha256(raw.encode()).hexdigest()


class Persister:
    def __init__(self, db: Session, scan_job_id: int, now: datetime):
        self.db = db
        self.job_id = scan_job_id
        self.now = now
        self._host_ids: dict[IPAddress, int] = {}
        self._service_ids: dict[tuple[IPAddress, int, str], int] = {}
        # 이번 스캔에서 저장한 finding: fingerprint -> 스냅샷용 요약 (diff 입력)
        self.findings: dict[str, dict[str, Any]] = {}
        self.closed_host_ids: set[int] = set()

    # ── 기본 upsert ──
    def host_id(self, ip: IPAddress) -> int:
        if ip not in self._host_ids:
            stmt = (
                insert(Host)
                .values(ip=str(ip), first_seen=self.now, last_seen=self.now, last_scan_job_id=self.job_id)
                .on_conflict_do_update(index_elements=[Host.ip], set_={"last_seen": self.now, "last_scan_job_id": self.job_id})
                .returning(Host.id)
            )
            self._host_ids[ip] = self.db.execute(stmt).scalar_one()
        return self._host_ids[ip]

    def service_id(self, ip: IPAddress, port: int, protocol: str = "tcp", **fields: Any) -> int:
        key = (ip, port, protocol)
        if key in self._service_ids and not fields:
            return self._service_ids[key]
        values = {"host_id": self.host_id(ip), "port": port, "protocol": protocol, "state": "open",
                  "first_seen": self.now, "last_seen": self.now, **fields}  # fmt: skip
        update_set: dict[str, Any] = {"state": "open", "last_seen": self.now}
        # nmap이 모르는 값(None)으로 기존 식별 결과를 지우지 않는다
        update_set.update({k: v for k, v in fields.items() if v is not None})
        stmt = (
            insert(Service)
            .values(**values)
            .on_conflict_do_update(constraint="uq_services_host_port_proto", set_=update_set)
            .returning(Service.id)
        )
        self._service_ids[key] = self.db.execute(stmt).scalar_one()
        return self._service_ids[key]

    # ── 단계별 저장 ──
    def save_stage(self, result: StageResult) -> None:
        for op in result.open_ports:
            self.service_id(op.ip, op.port, op.protocol)
        for s in result.services:
            self.service_id(s.ip, s.port, s.protocol, service=s.service, product=s.product,
                            version=s.version, tunnel=s.tunnel)  # fmt: skip
        for ep in result.web_endpoints:
            sid = self.service_id(ep.ip, ep.port)
            fields = {"scheme": ep.scheme, "status_code": ep.status_code, "title": ep.title,
                      "server": ep.server, "technologies": ep.technologies, "last_seen": self.now}  # fmt: skip
            self.db.execute(
                insert(WebEndpoint)
                .values(service_id=sid, url=ep.url, first_seen=self.now, **fields)
                .on_conflict_do_update(constraint="uq_web_endpoints_service_url", set_=fields)
            )
        for c in result.certificates:
            sid = self.service_id(c.ip, c.port)
            fields = {"subject": c.subject, "sans": c.sans, "issuer": c.issuer, "not_before": c.not_before,
                      "not_after": c.not_after, "tls_versions": c.tls_versions, "ciphers": c.ciphers,
                      "self_signed": c.self_signed, "expired": c.expired, "last_seen": self.now}  # fmt: skip
            self.db.execute(
                insert(Certificate)
                .values(service_id=sid, fingerprint_sha256=c.fingerprint_sha256, first_seen=self.now, **fields)
                .on_conflict_do_update(constraint="uq_certificates_service_fp", set_=fields)
            )
        for f in result.findings:
            self._save_finding(f)
        self.db.flush()

    def _save_finding(self, f) -> None:
        host_id = self.host_id(f.ip)
        sid = self.service_id(f.ip, f.port) if f.port else None
        fields = {"severity": f.severity, "title": f.title, "evidence": f.evidence, "service_id": sid,
                  "last_seen": self.now, "last_scan_job_id": self.job_id}  # fmt: skip
        fp = finding_fingerprint(f.ip, f.port, f.source, f.rule_id, f.dedupe_key)
        stmt = insert(Finding).values(
            host_id=host_id, port=f.port, source=f.source, rule_id=f.rule_id, status="open",
            fingerprint=fp, first_seen=self.now, **fields,
        )  # fmt: skip
        # 'fixed'로 처리했는데 다시 발견되면 재오픈(회귀). 'accepted'는 사용자의 위험 수용이므로 유지.
        reopen = case((Finding.status == "fixed", "open"), else_=Finding.status)
        fid = self.db.execute(stmt.on_conflict_do_update(index_elements=[Finding.fingerprint],
                                                         set_={**fields, "status": reopen}).returning(Finding.id)).scalar_one()  # fmt: skip
        self.findings[fp] = {"id": fid, "ip": str(f.ip), "port": f.port, "source": f.source, "rule_id": f.rule_id,
                             "title": f.title, "severity": f.severity}  # fmt: skip

    # ── 마무리 ──
    def close_missing_services(self, ctx: ScanContext) -> int:
        """이번에 확인한 포트 범위 안에서 더 이상 열려 있지 않은 서비스를 closed로 바꾼다."""
        found = {(op.ip, op.port) for op in ctx.all("open_ports")}
        scanned_hosts = [str(ip) for ip in ctx.targets]
        q = (
            select(Service.id, Host.ip, Service.port, Service.host_id)
            .join(Host)
            .where(Host.ip.in_(scanned_hosts), Service.state == "open", Service.protocol == "tcp")
        )
        if ctx.ports is not None:
            q = q.where(Service.port.in_(ctx.ports))
        rows = [r for r in self.db.execute(q).all() if (_ip(r.ip), r.port) not in found]
        closed = [r.id for r in rows]
        self.closed_host_ids = {r.host_id for r in rows}  # 이번 스캔에서 안 보인 호스트도 점수 재계산 대상
        if closed:
            self.db.execute(update(Service).where(Service.id.in_(closed)).values(state="closed"))
        return len(closed)

    def update_risk_scores(self, host_ids: list[int]) -> None:
        update_risk_scores(self.db, host_ids)

    def snapshot(self, ctx: ScanContext, stages_ok: list[str], stage_errors: list[str]) -> dict[str, Any]:
        """스캔 결과 요약. 다음 스캔의 diff 기준이 된다 (app/worker/diff.py, 형식 version 2)."""
        ports = sorted({(str(op.ip), op.port) for op in ctx.all("open_ports")}, key=lambda x: (_ip(x[0]), x[1]))
        exposed = {ip for ip, _ in ports}
        svc_info = {(str(s.ip), s.port): s for s in ctx.all("services")}
        services = {}
        for ip, port in ports:
            s = svc_info.get((ip, port))
            services[f"{ip}:{port}"] = {
                "id": self._service_ids.get((_ip(ip), port, "tcp")),
                "service": s.service if s else None, "product": s.product if s else None, "version": s.version if s else None,
            }  # fmt: skip
        summary = {
            "version": 2,
            "targets": len(ctx.targets),
            "profile": ctx.profile,
            "ports_scanned": "all" if ctx.ports is None else sorted(ctx.ports),
            "stages_ok": sorted(stages_ok),
            "stage_errors": sorted(stage_errors),
            "hosts": {str(ip): hid for ip, hid in self._host_ids.items() if str(ip) in exposed},
            "hosts_with_open_ports": len({ip for ip, _ in ports}),
            "open_ports": [f"{ip}:{p}" for ip, p in ports],
            "services": services,
            "findings": self.findings,
            "findings_by_severity": dict(Counter(f["severity"] for f in self.findings.values())),
            "web_endpoints": len(ctx.all("web_endpoints")),
            "certificates": len(ctx.all("certificates")),
        }
        self.db.execute(
            insert(ScanSnapshot)
            .values(scan_job_id=self.job_id, summary=summary)
            .on_conflict_do_update(index_elements=[ScanSnapshot.scan_job_id], set_={"summary": summary})
        )
        return summary

    @property
    def touched_host_ids(self) -> list[int]:
        return list(self._host_ids.values())


def update_risk_scores(db: Session, host_ids: list[int] | None = None) -> None:
    """위험 점수 재계산 (app/core/risk.py). host_ids가 None이면 전체."""
    hq = select(Host.id)
    if host_ids is not None:
        if not host_ids:
            return
        hq = hq.where(Host.id.in_(host_ids))
    ids = list(db.scalars(hq))
    sevs: dict[int, list[str]] = {i: [] for i in ids}
    for hid, sev in db.execute(select(Finding.host_id, Finding.severity).where(Finding.host_id.in_(ids), Finding.status == "open")):
        sevs[hid].append(sev)
    ports: dict[int, list[int]] = {i: [] for i in ids}
    for hid, port in db.execute(select(Service.host_id, Service.port).where(Service.host_id.in_(ids), Service.state == "open")):
        ports[hid].append(port)
    for hid in ids:
        db.execute(update(Host).where(Host.id == hid).values(risk_score=risk.host_score(sevs[hid], ports[hid])))


def _ip(v: Any) -> IPAddress:
    import ipaddress

    return ipaddress.ip_address(str(v))


def max_severity(severities: list[str]) -> str | None:
    return max(severities, key=lambda s: SEVERITY_RANK[s]) if severities else None
