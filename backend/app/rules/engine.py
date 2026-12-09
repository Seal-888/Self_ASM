"""YAML 규칙 엔진. 스캔 결과(ScanContext)를 읽어 FindingInfo를 만든다."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.scanners.base import FindingInfo, ScanContext

DEFAULT_RULES_PATH = Path(__file__).with_name("default.yaml")

RuleType = Literal["open_port", "nuclei_tag", "tls_version", "cert_expired", "cert_expiring", "cert_self_signed", "http_without_https"]


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,80}$")
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    type: RuleType
    remediation: str | None = None
    ports: list[int] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    versions: list[str] = Field(default_factory=list)
    days: int = 30


class RuleSet(BaseModel):
    rules: list[Rule]

    @property
    def watched_ports(self) -> set[int]:
        """포트 프로파일에 반드시 포함해야 하는 포트."""
        return {p for r in self.rules if r.type == "open_port" for p in r.ports}


@lru_cache
def load_rules(path: str | None = None) -> RuleSet:
    rules = RuleSet.model_validate(yaml.safe_load(Path(path or DEFAULT_RULES_PATH).read_text(encoding="utf-8")))
    ids = [r.id for r in rules.rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids")
    return rules


def _finding(rule: Rule, ip, port, evidence: dict, dedupe_key: str = "") -> FindingInfo:
    if rule.remediation:
        evidence = {**evidence, "remediation": rule.remediation}
    return FindingInfo(
        ip=ip, port=port, source="rule", rule_id=rule.id, title=rule.title,
        severity=rule.severity, evidence=evidence, dedupe_key=dedupe_key,
    )  # fmt: skip


def _open_port(rule: Rule, ctx: ScanContext, now: datetime) -> Iterable[FindingInfo]:
    services = {(s.ip, s.port): s for s in ctx.all("services")}
    ports, names = set(rule.ports), {n.lower() for n in rule.services}
    seen = set()
    for op in ctx.all("open_ports"):
        svc = services.get((op.ip, op.port))
        svc_name = (svc.service or "").lower() if svc else ""
        if (op.port in ports or svc_name in names) and (op.ip, op.port) not in seen:
            seen.add((op.ip, op.port))
            yield _finding(
                rule, op.ip, op.port,
                {"port": op.port, "service": svc_name or None, "product": svc.product if svc else None,
                 "version": svc.version if svc else None, "matched_by": "port" if op.port in ports else "service"},
            )  # fmt: skip


def _nuclei_tag(rule: Rule, ctx: ScanContext, now: datetime) -> Iterable[FindingInfo]:
    wanted = {t.lower() for t in rule.tags}
    for f in ctx.all("findings"):
        if f.source == "nuclei" and wanted.intersection(f.evidence.get("tags", [])):
            yield _finding(
                rule, f.ip, f.port,
                {"template_id": f.rule_id, "template_name": f.title, "matched_at": f.evidence.get("matched_at")},
                dedupe_key=str(f.evidence.get("matched_at", "")),
            )  # fmt: skip


def _tls_version(rule: Rule, ctx: ScanContext, now: datetime) -> Iterable[FindingInfo]:
    weak = {v.lower() for v in rule.versions}
    for c in ctx.all("certificates"):
        hit = sorted(weak.intersection(c.tls_versions))
        if hit:
            yield _finding(rule, c.ip, c.port, {"weak_versions": hit, "supported_versions": c.tls_versions})


def _cert_expired(rule: Rule, ctx: ScanContext, now: datetime) -> Iterable[FindingInfo]:
    for c in ctx.all("certificates"):
        if c.expired:
            yield _finding(rule, c.ip, c.port, _cert_evidence(c), dedupe_key=c.fingerprint_sha256)


def _cert_expiring(rule: Rule, ctx: ScanContext, now: datetime) -> Iterable[FindingInfo]:
    limit = now + timedelta(days=rule.days)
    for c in ctx.all("certificates"):
        if not c.expired and c.not_after and now <= c.not_after <= limit:
            ev = {**_cert_evidence(c), "days_left": (c.not_after - now).days}
            yield _finding(rule, c.ip, c.port, ev, dedupe_key=c.fingerprint_sha256)


def _cert_self_signed(rule: Rule, ctx: ScanContext, now: datetime) -> Iterable[FindingInfo]:
    for c in ctx.all("certificates"):
        if c.self_signed:
            yield _finding(rule, c.ip, c.port, _cert_evidence(c), dedupe_key=c.fingerprint_sha256)


def _http_without_https(rule: Rule, ctx: ScanContext, now: datetime) -> Iterable[FindingInfo]:
    schemes: dict = defaultdict(set)
    urls: dict = defaultdict(list)
    for ep in ctx.all("web_endpoints"):
        schemes[ep.ip].add(ep.scheme)
        urls[ep.ip].append(ep)
    for ip, sch in schemes.items():
        if sch == {"http"}:
            for ep in urls[ip]:
                yield _finding(rule, ip, ep.port, {"url": ep.url, "status_code": ep.status_code})


def _cert_evidence(c) -> dict:
    return {
        "subject": c.subject,
        "issuer": c.issuer,
        "not_after": c.not_after.isoformat() if c.not_after else None,
        "fingerprint_sha256": c.fingerprint_sha256,
    }


_MATCHERS: dict[str, Callable[[Rule, ScanContext, datetime], Iterable[FindingInfo]]] = {
    "open_port": _open_port,
    "nuclei_tag": _nuclei_tag,
    "tls_version": _tls_version,
    "cert_expired": _cert_expired,
    "cert_expiring": _cert_expiring,
    "cert_self_signed": _cert_self_signed,
    "http_without_https": _http_without_https,
}


def evaluate(ctx: ScanContext, rules: RuleSet, *, now: datetime | None = None) -> list[FindingInfo]:
    now = now or datetime.now(UTC)
    out: list[FindingInfo] = []
    for rule in rules.rules:
        out.extend(_MATCHERS[rule.type](rule, ctx, now))
    return out
