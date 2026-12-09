"""Security Group 규칙 ↔ 실제 스캔 결과 상관 분석 (D-045).

호스트 IP에 연결된 AWS 리소스(EC2, EIP, ALB, NLB, RDS 등)의 SG에서 0.0.0.0/0 또는 ::/0에 열린 TCP 포트를 구한 뒤:
- 확인된 노출: SG에서 인터넷에 열려 있고 스캔에서도 열린 포트
    → finding `aws-sg-exposure-confirmed` + 같은 ip:port의 기존 finding 심각도를 한 단계 올림
- 잠재 노출: SG에서 열려 있지만 스캔에서 열린 것을 보지 못한 포트 (닫힘이거나 아직 확인 못 함)
    → finding `aws-sg-exposure-potential`
- 넓은 범위 개방: 한 규칙이 WIDE_RANGE개보다 많은 포트(또는 전체 트래픽)를 연다 → 포트별 대신 규칙당 1건

멱등: 원래 심각도를 evidence.aws_exposure.original_severity에 두고 항상 그 값에서 계산한다. 노출이 사라지면 원래대로 돌린다.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import case, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.risk import SENSITIVE_PORTS, WEB_PORTS
from app.models import AwsResource, AwsResourceIp, Finding, Host, Service
from app.worker.persist import finding_fingerprint

CONFIRMED = "aws-sg-exposure-confirmed"
POTENTIAL = "aws-sg-exposure-potential"
WIDE = "aws-sg-wide-open"
AWS_RULES = (CONFIRMED, POTENTIAL, WIDE)
WIDE_RANGE = 16
SG_KINDS = ("dedicated", "dynamic")  # Route53 레코드는 SG를 갖지 않는다
BUMPABLE_SOURCES = ("rule", "nuclei", "tlsx")
SEVERITY_UP = {"info": "low", "low": "medium", "medium": "high", "high": "critical", "critical": "critical"}


def confirmed_severity(port: int) -> str:
    if port in SENSITIVE_PORTS:
        return "high"
    if port in WEB_PORTS:
        return "info"  # 웹 포트가 인터넷에 열린 것은 대개 의도된 것. 기록만 한다.
    return "medium"


def potential_severity(port: int) -> str:
    return "medium" if port in SENSITIVE_PORTS else "low"


@dataclass
class Exposure:
    """한 호스트의 SG 인터넷 개방 상태."""

    ports: dict[int, list[dict]] = field(default_factory=lambda: defaultdict(list))  # 좁은 규칙: 포트 → 근거
    wide: list[dict] = field(default_factory=list)  # 넓은 규칙
    resources: list[dict] = field(default_factory=list)

    def world_open(self, port: int) -> list[dict]:
        hits = list(self.ports.get(port, []))
        hits += [w for w in self.wide if w["from_port"] <= port <= w["to_port"]]
        return hits


def host_exposures(db: Session, host_ids: list[int] | None) -> dict[int, tuple[str, Exposure]]:
    """host_id → (ip, Exposure). AWS 리소스와 연결된 호스트만."""
    q = (
        select(Host.id, Host.ip, AwsResource.id, AwsResource.arn, AwsResource.resource_type, AwsResource.account_pk,
               AwsResource.region, AwsResource.security_groups)
        .join(AwsResourceIp, AwsResourceIp.ip == Host.ip)
        .join(AwsResource, AwsResource.id == AwsResourceIp.resource_id)
        .where(AwsResource.active, AwsResourceIp.kind.in_(SG_KINDS))
    )  # fmt: skip
    if host_ids is not None:
        q = q.where(Host.id.in_(host_ids))
    rows = db.execute(q).all()
    sg_keys = {(r.account_pk, r.region, sg) for r in rows for sg in r.security_groups}
    sg_rules: dict[tuple, list[dict]] = {}
    if sg_keys:
        sg_q = select(AwsResource.account_pk, AwsResource.region, AwsResource.name, AwsResource.details).where(
            AwsResource.resource_type == "security_group", AwsResource.active,
            AwsResource.account_pk.in_({k[0] for k in sg_keys}), AwsResource.name.in_({k[2] for k in sg_keys}),
        )  # fmt: skip
        for acct, region, name, details in db.execute(sg_q):
            sg_rules[(acct, region, name)] = details.get("ingress", [])

    out: dict[int, tuple[str, Exposure]] = {}
    for r in rows:
        ip, exp = out.setdefault(r.id, (str(r[1]), Exposure()))
        exp.resources.append({"arn": r.arn, "type": r.resource_type})
        for sg in r.security_groups:
            for rule in sg_rules.get((r.account_pk, r.region, sg), []):
                if not rule.get("world") or rule.get("protocol") not in ("tcp", "-1"):
                    continue
                lo, hi = int(rule.get("from_port") or 0), int(rule.get("to_port") or 65535)
                ev = {"sg": sg, "protocol": rule["protocol"], "from_port": lo, "to_port": hi,
                      "sources": [s for s in rule.get("sources", []) if s in ("0.0.0.0/0", "::/0")], "resource": r.arn}  # fmt: skip
                if hi - lo + 1 > WIDE_RANGE:
                    if ev not in exp.wide:
                        exp.wide.append(ev)
                else:
                    for p in range(lo, hi + 1):
                        if ev not in exp.ports[p]:
                            exp.ports[p].append(ev)
    return out


def correlate(db: Session, host_ids: list[int] | None, now: datetime) -> set[int]:
    """상관 분석 결과를 findings에 반영한다. 점수 재계산이 필요한 host_id 집합을 돌려준다."""
    exposures = host_exposures(db, host_ids)
    if host_ids is not None:
        scope_ids = list(host_ids)
    else:
        # 전체 실행: 노출이 있는 호스트 + 이전에 AWS finding이나 심각도 상향이 있었던 호스트(매핑이 사라졌을 수 있음)
        prior = db.scalars(select(Finding.host_id).where(Finding.host_id.is_not(None),
                                                         (Finding.source == "aws") | Finding.evidence.has_key("aws_exposure")))  # fmt: skip
        scope_ids = sorted(set(exposures) | set(prior))
    if not scope_ids:
        return set()
    services = defaultdict(dict)
    for hid, port, state in db.execute(select(Service.host_id, Service.port, Service.state)
                                       .where(Service.host_id.in_(scope_ids), Service.protocol == "tcp")):  # fmt: skip
        services[hid][port] = state

    wanted: dict[str, dict[str, Any]] = {}
    confirmed_ports: dict[int, dict[int, list[dict]]] = defaultdict(dict)
    for hid, (ip, exp) in exposures.items():
        addr = ipaddress.ip_address(ip)
        open_ports = {p for p, st in services[hid].items() if st == "open"}
        for port in sorted(open_ports):
            hits = exp.world_open(port)
            if hits:
                confirmed_ports[hid][port] = hits
                _want(wanted, addr, hid, port, CONFIRMED, confirmed_severity(port),
                      f"확인된 노출: 포트 {port}이(가) Security Group에서 인터넷에 열려 있고 스캔에서도 열림",
                      {"verdict": "confirmed", "scan_state": "open", "rules": hits, "resources": exp.resources})  # fmt: skip
        for port, hits in sorted(exp.ports.items()):
            if port in open_ports:
                continue
            state = "closed" if services[hid].get(port) == "closed" else "unverified"
            _want(wanted, addr, hid, port, POTENTIAL, potential_severity(port),
                  f"잠재 노출: 포트 {port}이(가) Security Group에서 인터넷에 열려 있으나 스캔에서는 열려 있지 않음",
                  {"verdict": "potential", "scan_state": state, "rules": hits, "resources": exp.resources})  # fmt: skip
        for w in exp.wide:
            rng = "전체 포트" if (w["from_port"], w["to_port"]) == (0, 65535) else f"포트 {w['from_port']}-{w['to_port']}"
            _want(wanted, addr, hid, None, WIDE, "medium", f"Security Group {w['sg']}이(가) {rng}를 인터넷에 개방",
                  {"verdict": "potential", "rules": [w], "resources": exp.resources,
                   "open_in_range": sorted(p for p in open_ports if w["from_port"] <= p <= w["to_port"])},
                  dedupe=f"{w['sg']}:{w['from_port']}-{w['to_port']}")  # fmt: skip

    _upsert(db, wanted, now)
    _resolve_stale(db, scope_ids, set(wanted), now)
    _bump(db, scope_ids, confirmed_ports)
    return set(scope_ids)


def _want(wanted: dict, ip, hid: int, port: int | None, rule_id: str, severity: str, title: str, evidence: dict,
          dedupe: str = "") -> None:  # fmt: skip
    fp = finding_fingerprint(ip, port, "aws", rule_id, dedupe)
    wanted[fp] = {"host_id": hid, "port": port, "rule_id": rule_id, "severity": severity, "title": title, "evidence": evidence}


def _upsert(db: Session, wanted: dict[str, dict], now: datetime) -> None:
    for fp, f in wanted.items():
        fields = {"severity": f["severity"], "title": f["title"], "evidence": f["evidence"], "last_seen": now}
        stmt = insert(Finding).values(host_id=f["host_id"], port=f["port"], source="aws", rule_id=f["rule_id"], status="open",
                                      fingerprint=fp, first_seen=now, **fields)  # fmt: skip
        reopen = case((Finding.status == "fixed", "open"), else_=Finding.status)
        db.execute(stmt.on_conflict_do_update(index_elements=[Finding.fingerprint], set_={**fields, "status": reopen}))


def _resolve_stale(db: Session, host_ids: list[int], keep: set[str], now: datetime) -> None:
    stale = db.scalars(select(Finding).where(Finding.host_id.in_(host_ids), Finding.source == "aws",
                                             Finding.rule_id.in_(AWS_RULES), Finding.status == "open")).all()  # fmt: skip
    for f in stale:
        if f.fingerprint not in keep:
            f.status = "fixed"
            f.status_note = "자동 해결: Security Group 또는 스캔 결과가 바뀌어 더 이상 해당하지 않음"


def _bump(db: Session, host_ids: list[int], confirmed: dict[int, dict[int, list[dict]]]) -> None:
    rows = db.scalars(select(Finding).where(Finding.host_id.in_(host_ids), Finding.source.in_(BUMPABLE_SOURCES),
                                            Finding.port.is_not(None))).all()  # fmt: skip
    for f in rows:
        ev = dict(f.evidence or {})
        prev = ev.get("aws_exposure")
        original = prev["original_severity"] if prev else f.severity
        hits = confirmed.get(f.host_id, {}).get(f.port)
        if hits:
            ev["aws_exposure"] = {"confirmed": True, "original_severity": original, "sgs": sorted({h["sg"] for h in hits})}
            f.severity = SEVERITY_UP[original]
            f.evidence = ev
        elif prev:
            ev.pop("aws_exposure")
            f.severity = original
            f.evidence = ev
