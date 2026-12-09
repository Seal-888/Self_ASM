"""스캔 파이프라인 오케스트레이션 (DB/Redis에 의존하지 않는 부분은 테스트에서 그대로 쓴다)."""

from __future__ import annotations

import ipaddress
import logging
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.aws.correlate import correlate
from app.core.config import Settings
from app.core.scope import ScopeRule, TargetValidationError, expand, ip_allowed, validate_target
from app.models import Finding, ScanJob, ScopeRuleModel
from app.rules.engine import RuleSet, evaluate, load_rules
from app.scanners.base import CancelCheck, ScanContext, Scanner, StageResult, ToolCancelled, ToolRunner
from app.scanners.httpx import HttpxScanner
from app.scanners.naabu import NaabuScanner
from app.scanners.nmap import NmapScanner
from app.scanners.nuclei import NucleiScanner
from app.scanners.ports import ports_for_profile
from app.scanners.tlsx import TlsxScanner
from app.services.audit import SYSTEM_WORKER, audit
from app.services.scan_settings import apply_rates
from app.worker.diff import ChangeSpec, record_changes
from app.worker.persist import Persister

log = logging.getLogger(__name__)

SCANNER_CLASSES: list[type[Scanner]] = [NaabuScanner, NmapScanner, HttpxScanner, TlsxScanner, NucleiScanner]

# 테스트에서 실제 도구 대신 fixture를 돌려주는 실행기로 바꿀 수 있는 지점 (None이면 run_tool)
TOOL_RUNNER: ToolRunner | None = None


class StageListener:
    """진행률 기록 인터페이스 (ProgressTracker가 구현). 테스트에서는 아무것도 안 하는 기본 구현을 쓴다."""

    def stage(self, name: str, status: str, **extra) -> None:  # noqa: D401
        pass


@dataclass
class PipelineOutcome:
    status: str  # succeeded | partial | failed | cancelled
    error: str | None = None
    stats: dict = field(default_factory=dict)
    changes: list[ChangeSpec] = field(default_factory=list)


def load_scope_rules(db: Session) -> list[ScopeRule]:
    rows = db.execute(select(ScopeRuleModel.id, ScopeRuleModel.cidr, ScopeRuleModel.type)).all()
    return [ScopeRule(id=r.id, cidr=ipaddress.ip_network(str(r.cidr)), type=r.type) for r in rows]


def resolve_targets(db: Session, job: ScanJob, settings: Settings) -> tuple[list, list]:
    """스코프 2차 검사: 정책 재검증 후 IP 단위로 현재 스코프 규칙을 적용한다."""
    net = ipaddress.ip_network(str(job.target.value))
    validate_target(
        net,
        max_ipv4_prefix=settings.scan_max_ipv4_prefix,
        max_ipv6_prefix=settings.scan_max_ipv6_prefix,
        allow_private=settings.scan_allow_private,
    )
    rules = load_scope_rules(db)
    allowed, dropped = [], []
    for ip in expand(net):
        (allowed if ip_allowed(ip, rules) else dropped).append(ip)
    return allowed, dropped


def run_pipeline(
    db: Session,
    job: ScanJob,
    settings: Settings,
    *,
    listener: StageListener | None = None,
    should_cancel: CancelCheck | None = None,
    runner: ToolRunner | None = None,
    rules: RuleSet | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> PipelineOutcome:
    listener = listener or StageListener()
    settings = apply_rates(db, settings)  # 대시보드에서 저장한 스캔 속도 반영 (상한 적용)
    should_cancel = should_cancel or (lambda: False)
    rules = rules or load_rules()

    # ── scope ──
    listener.stage("scope", "running")
    try:
        targets, dropped = resolve_targets(db, job, settings)
    except TargetValidationError as e:
        listener.stage("scope", "failed", error=e.message)
        return PipelineOutcome("failed", error=f"{e.code}: {e.message}")
    if dropped:
        audit(db, actor=SYSTEM_WORKER, action="scan.targets_dropped", object_type="scan_job", object_id=job.id,
              detail={"count": len(dropped), "sample": [str(ip) for ip in dropped[:20]],
                      "reason": "out of scope at scan time"})  # fmt: skip
    if not targets:
        listener.stage("scope", "failed", error="no in-scope IPs")
        db.commit()
        return PipelineOutcome("failed", error="scope_empty: 스캔 시점에 스코프 안의 IP가 없습니다.")
    listener.stage("scope", "done", targets=len(targets), dropped=len(dropped))

    started = now()
    ctx = ScanContext(
        started_at=started,
        scan_job_id=job.id,
        profile=job.profile,
        targets=targets,
        ports=ports_for_profile(job.profile, rule_ports=rules.watched_ports, nmap_services_path=settings.nmap_services_path),  # fmt: skip
    )
    persister = Persister(db, job.id, started)
    errors: dict[str, str] = {}

    def cancelled() -> PipelineOutcome:
        db.commit()  # 그때까지 수집한 결과는 보존
        return PipelineOutcome("cancelled", stats=_stats(ctx, errors))

    # ── 스캐너 단계 ──
    for cls in SCANNER_CLASSES:
        scanner = cls(settings, runner=runner or TOOL_RUNNER, should_cancel=should_cancel)
        if should_cancel():
            return cancelled()
        if not scanner.applies_to(ctx):
            listener.stage(scanner.name, "skipped")
            continue
        listener.stage(scanner.name, "running")
        try:
            result = scanner.run(ctx)
        except ToolCancelled:
            return cancelled()
        except Exception as e:  # 단계 실패는 기록하고 다음 단계로 (가능한 결과는 저장)
            log.exception("stage %s failed (job %s)", scanner.name, job.id)
            errors[scanner.name] = str(e)[:1000]
            ctx.results[scanner.name] = StageResult(stage=scanner.name, errors=[str(e)[:1000]])
            listener.stage(scanner.name, "failed", error=str(e)[:300])
            if scanner.name == "naabu":  # 포트 디스커버리 없이는 진행할 수 없다
                db.commit()
                return PipelineOutcome("failed", error=f"naabu: {e}"[:1000], stats=_stats(ctx, errors))
            continue
        ctx.results[scanner.name] = result
        if result.errors:
            errors[scanner.name] = "; ".join(result.errors)[:1000]
        persister.save_stage(result)
        db.commit()
        listener.stage(scanner.name, "done", **_stage_counts(result))

    # ── 규칙 엔진 ──
    listener.stage("rules", "running")
    rule_findings = evaluate(ctx, rules, now=started)
    ctx.results["rules"] = StageResult(stage="rules", findings=rule_findings)
    persister.save_stage(ctx.results["rules"])
    listener.stage("rules", "done", findings=len(rule_findings))

    # ── 정리: 닫힌 포트, 위험 점수, 스냅샷 ──
    listener.stage("persist", "running")
    closed = persister.close_missing_services(ctx)
    stages_ok = [name for name in ctx.results if name not in errors]
    snapshot = persister.snapshot(ctx, stages_ok, list(errors))
    changes = record_changes(db, job, snapshot)  # 이전 성공 스캔과 diff (자동 해결 포함)
    # 포트가 닫혔거나 finding이 자동 해결된 호스트는 이번 스캔 결과에 없을 수 있으므로 함께 재계산
    resolved = [c.ref_id for c in changes if c.change_type == "resolved_finding"]
    resolved_hosts = set(db.scalars(select(Finding.host_id).where(Finding.id.in_(resolved)))) if resolved else set()
    rescore = set(persister.touched_host_ids) | persister.closed_host_ids | resolved_hosts
    # AWS Security Group과 상관 분석: 확인된/잠재 노출, 기존 finding 심각도 상향 (D-045). AWS 매핑이 없으면 아무것도 안 한다.
    rescore |= correlate(db, sorted(rescore), started)
    persister.update_risk_scores(sorted(rescore))
    db.commit()
    listener.stage("persist", "done", closed_ports=closed)

    stats = _stats(ctx, errors) | {"closed_ports": closed, "changes": dict(Counter(c.change_type for c in changes))}
    return PipelineOutcome("partial" if errors else "succeeded", stats=stats, changes=changes)


def _stage_counts(r: StageResult) -> dict[str, int]:
    return {k: len(getattr(r, k)) for k in ("open_ports", "services", "web_endpoints", "certificates", "findings") if getattr(r, k)}


def _stats(ctx: ScanContext, errors: dict[str, str]) -> dict:
    findings = [f for r in ctx.results.values() for f in r.findings]
    return {
        "targets": len(ctx.targets),
        "ports_per_host": "all" if ctx.ports is None else len(ctx.ports),
        "open_ports": len(ctx.all("open_ports")),
        "hosts_up": len({op.ip for op in ctx.all("open_ports")}),
        "web_endpoints": len(ctx.all("web_endpoints")),
        "certificates": len(ctx.all("certificates")),
        "findings": len(findings),
        "stage_errors": errors,
    }
