"""스캔 결과 저장. 같은 host/port/finding은 upsert하고 last_seen을 갱신한다."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime
from typing import Any

from sqlalchemy import case, func, literal_column, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import Certificate, Change, Finding, Host, ScanSnapshot, Service, WebEndpoint
from app.models._types import SEVERITY_RANK
from app.scanners.base import IPAddress, ScanContext, StageResult

SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}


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
        # 이번 스캔 전에 알려져 있던 서비스 상태: host_id -> {(port, proto): (state, product, version)}
        self._known_services: dict[int, dict[tuple[int, str], tuple[str, str | None, str | None]]] = {}
        self._seen_versions: set[tuple[IPAddress, int, str]] = set()
        self.changes = 0

    def _change(self, change_type: str, ref_table: str, ref_id: int, **detail: Any) -> None:
        self.db.add(Change(scan_job_id=self.job_id, change_type=change_type, ref_table=ref_table, ref_id=ref_id,
                           detail={k: v for k, v in detail.items() if v is not None}))  # fmt: skip
        self.changes += 1

    # ── 기본 upsert ──
    def host_id(self, ip: IPAddress) -> int:
        if ip not in self._host_ids:
            stmt = (
                insert(Host)
                .values(ip=str(ip), first_seen=self.now, last_seen=self.now, last_scan_job_id=self.job_id)
                .on_conflict_do_update(index_elements=[Host.ip], set_={"last_seen": self.now, "last_scan_job_id": self.job_id})
                .returning(Host.id, literal_column("(xmax = 0)"))  # xmax=0 → 새로 INSERT된 행
            )
            hid, inserted = self.db.execute(stmt).one()
            self._host_ids[ip] = hid
            self._known_services[hid] = {
                (port, proto): (state, product, version)
                for port, proto, state, product, version in self.db.execute(
                    select(Service.port, Service.protocol, Service.state, Service.product, Service.version).where(Service.host_id == hid)
                )
            }
            if inserted:
                self._change("new_host", "hosts", hid, ip=str(ip))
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
        first_touch = key not in self._service_ids
        hid = values["host_id"]
        sid = self.db.execute(stmt).scalar_one()
        self._service_ids[key] = sid
        prev = self._known_services[hid].get((port, protocol))
        if first_touch and (prev is None or prev[0] != "open"):
            self._change("new_port", "services", sid, ip=str(ip), port=port, protocol=protocol, reopened=prev is not None or None)
        product, version = fields.get("product"), fields.get("version")
        if prev and key not in self._seen_versions and (product or version):
            self._seen_versions.add(key)
            if prev[2] and version and (prev[1], prev[2]) != (product or prev[1], version):
                self._change("version_changed", "services", sid, ip=str(ip), port=port,
                             before=" ".join(filter(None, prev[1:])), after=" ".join(filter(None, (product, version))))  # fmt: skip
        return sid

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
        prev_status = self.db.scalar(select(Finding.status).where(Finding.fingerprint == fp))
        stmt = insert(Finding).values(
            host_id=host_id, port=f.port, source=f.source, rule_id=f.rule_id, status="open",
            fingerprint=fp, first_seen=self.now, **fields,
        )  # fmt: skip
        # 'fixed'로 처리했는데 다시 발견되면 재오픈(회귀). 'accepted'는 사용자의 위험 수용이므로 유지.
        reopen = case((Finding.status == "fixed", "open"), else_=Finding.status)
        fid = self.db.execute(stmt.on_conflict_do_update(index_elements=[Finding.fingerprint],
                                                         set_={**fields, "status": reopen}).returning(Finding.id)).scalar_one()  # fmt: skip
        if prev_status is None or prev_status == "fixed":
            self._change("new_finding", "findings", fid, ip=str(f.ip), port=f.port, title=f.title, severity=f.severity,
                         regression=prev_status == "fixed" or None)  # fmt: skip

    # ── 마무리 ──
    def close_missing_services(self, ctx: ScanContext) -> int:
        """이번에 확인한 포트 범위 안에서 더 이상 열려 있지 않은 서비스를 closed로 바꾼다."""
        found = {(op.ip, op.port) for op in ctx.all("open_ports")}
        scanned_hosts = [str(ip) for ip in ctx.targets]
        q = (
            select(Service.id, Host.ip, Service.port)
            .join(Host)
            .where(Host.ip.in_(scanned_hosts), Service.state == "open", Service.protocol == "tcp")
        )
        if ctx.ports is not None:
            q = q.where(Service.port.in_(ctx.ports))
        closed = []
        for sid, ip, port in self.db.execute(q).all():
            if (_ip(ip), port) not in found:
                closed.append(sid)
                self._change("closed_port", "services", sid, ip=str(ip), port=port)
        if closed:
            self.db.execute(update(Service).where(Service.id.in_(closed)).values(state="closed"))
        return len(closed)

    def update_risk_scores(self, host_ids: list[int]) -> None:
        if not host_ids:
            return
        weight = case(*((Finding.severity == s, w) for s, w in SEVERITY_WEIGHT.items()), else_=0)
        scores = dict(
            self.db.execute(
                select(Finding.host_id, func.sum(weight))
                .where(Finding.host_id.in_(host_ids), Finding.status == "open")
                .group_by(Finding.host_id)
            ).all()
        )
        for hid in host_ids:
            self.db.execute(update(Host).where(Host.id == hid).values(risk_score=min(100, int(scores.get(hid) or 0))))

    def snapshot(self, ctx: ScanContext) -> dict[str, Any]:
        ports = sorted({(str(op.ip), op.port) for op in ctx.all("open_ports")})
        findings = [f for r in ctx.results.values() for f in r.findings]
        summary = {
            "targets": len(ctx.targets),
            "hosts_with_open_ports": len({ip for ip, _ in ports}),
            "open_ports": [f"{ip}:{p}" for ip, p in ports],
            "findings": sorted({f"{f.ip}|{f.port or ''}|{f.source}|{f.rule_id}" for f in findings}),
            "findings_by_severity": dict(Counter(f.severity for f in findings)),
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


def _ip(v: Any) -> IPAddress:
    import ipaddress

    return ipaddress.ip_address(str(v))


def max_severity(severities: list[str]) -> str | None:
    return max(severities, key=lambda s: SEVERITY_RANK[s]) if severities else None
