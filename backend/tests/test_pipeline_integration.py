"""fixture 기반 통합 테스트: 실제 도구 출력 → 파이프라인 → PostgreSQL 저장까지."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select

from app.core.config import get_settings
from app.models import AuditLog, Certificate, Finding, Host, ScanJob, ScanSnapshot, ScopeRuleModel, Service, Target, WebEndpoint
from app.worker.pipeline import run_pipeline
from tests.fake_tools import FX, FakeRunner

SCAN_TIME = datetime(2026, 12, 9, 2, 0, tzinfo=UTC)


@pytest.fixture
def lab(db, monkeypatch):
    monkeypatch.setenv("SCAN_ALLOW_PRIVATE", "true")
    monkeypatch.setenv("NMAP_SERVICES_PATH", str(FX / "nmap-services.sample"))
    get_settings.cache_clear()
    db.add(ScopeRuleModel(cidr="172.30.0.0/24", type="allow"))
    target = Target(value="172.30.0.8/29", tags=[])
    db.add(target)
    db.commit()
    return target


def new_job(db, target, profile="quick") -> ScanJob:
    job = ScanJob(target_id=target.id, profile=profile, status="running")
    db.add(job)
    db.commit()
    return job


def run(db, job, runner, **kw):
    return run_pipeline(db, job, get_settings(), runner=runner, now=lambda: SCAN_TIME, **kw)


def count(db, model) -> int:
    return db.scalar(select(func.count()).select_from(model))


def findings(db) -> set[tuple[str, int | None, str, str]]:
    rows = db.execute(select(Host.ip, Finding.port, Finding.rule_id, Finding.severity).join(Host)).all()
    return {(str(ip), port, rule, sev) for ip, port, rule, sev in rows}


def test_quick_scan_end_to_end(db, lab):
    runner = FakeRunner()
    outcome = run(db, new_job(db, lab), runner)
    assert outcome.status == "succeeded", outcome
    # quick: nuclei 생략, nmap은 열린 포트가 있는 호스트(3개)마다 한 번
    assert runner.tools() == ["naabu", "nmap", "nmap", "nmap", "httpx", "tlsx"]
    # 스코프 2차 검사 후 IP 목록 (/29 → 호스트 6개)
    assert runner.inputs["naabu"] == [f"172.30.0.{i}" for i in range(9, 15)]
    assert runner.inputs["httpx"] == ["172.30.0.10:443", "172.30.0.10:80", "172.30.0.11:8080"]
    assert runner.inputs["tlsx"] == ["172.30.0.10:443"]

    svcs = {(str(ip), p): (s, prod, ver) for ip, p, s, prod, ver in db.execute(
        select(Host.ip, Service.port, Service.service, Service.product, Service.version).join(Host))}  # fmt: skip
    assert svcs == {
        ("172.30.0.10", 80): ("http", "nginx", "1.27.5"),
        ("172.30.0.10", 443): ("http", "nginx", "1.27.5"),
        ("172.30.0.11", 8080): ("http", "nginx", "1.27.5"),
        ("172.30.0.12", 6379): ("redis", "Redis key-value store", "7.4.12"),
    }
    assert count(db, WebEndpoint) == 3 and count(db, Certificate) == 1

    assert findings(db) == {
        ("172.30.0.12", 6379, "exposed-database", "critical"),
        ("172.30.0.10", 443, "weak-tls-version", "medium"),
        ("172.30.0.10", 443, "certificate-expiring-soon", "low"),
        ("172.30.0.10", 443, "certificate-self-signed", "low"),
        ("172.30.0.11", 8080, "http-only", "low"),
    }
    risk = dict(db.execute(select(Host.ip, Host.risk_score)).all())
    assert {str(k): v for k, v in risk.items()} == {"172.30.0.10": 14, "172.30.0.11": 3, "172.30.0.12": 40}
    snap = db.scalar(select(ScanSnapshot.summary))
    assert snap["hosts_with_open_ports"] == 3 and len(snap["open_ports"]) == 4


def test_rescan_upserts_and_closes_missing_ports(db, lab):
    run(db, new_job(db, lab), FakeRunner())
    first_seen = db.scalar(select(Service.first_seen).where(Service.port == 6379))
    n_findings = count(db, Finding)

    # 두 번째 스캔: redis(6379)가 닫힘
    naabu = "\n".join(line for line in (FX / "naabu.jsonl").read_text().splitlines() if '"port":6379' not in line)
    outcome = run(db, new_job(db, lab), FakeRunner(naabu_override=naabu))
    assert outcome.status == "succeeded" and outcome.stats["closed_ports"] == 1
    assert count(db, Host) == 3 and count(db, Service) == 4  # 중복 행 없음 (upsert)
    redis_svc = db.scalars(select(Service).where(Service.port == 6379)).one()
    assert redis_svc.state == "closed" and redis_svc.first_seen == first_seen
    assert count(db, Finding) == n_findings  # 같은 finding은 같은 행


def test_fixed_finding_reopens_when_seen_again(db, lab):
    run(db, new_job(db, lab), FakeRunner())
    f = db.scalars(select(Finding).where(Finding.rule_id == "exposed-database")).one()
    f.status = "fixed"
    db.commit()
    run(db, new_job(db, lab), FakeRunner())
    db.refresh(f)
    assert f.status == "open"


def test_standard_profile_runs_nuclei(db, lab):
    runner = FakeRunner()
    outcome = run(db, new_job(db, lab, "standard"), runner)
    assert outcome.status == "succeeded"
    assert runner.tools()[-1] == "nuclei"
    assert "172.30.0.12:6379" in runner.inputs["nuclei"] and "https://172.30.0.10:443" in runner.inputs["nuclei"]
    naabu_ports = runner.calls[0][runner.calls[0].index("-p") + 1].split(",")
    assert len(naabu_ports) >= 1000  # top1000 ∪ quick
    nuclei_rules = {r for _, _, r, _ in findings(db) if r in {"weak-cipher-suites", "self-signed-ssl", "nginx-eol"}}
    assert nuclei_rules == {"weak-cipher-suites", "self-signed-ssl", "nginx-eol"}
    # 매처별 결과(tls-1.0, tls-1.1)가 한 행으로 합쳐져 증거를 덮어쓰지 않아야 한다
    assert db.scalar(select(func.count()).select_from(Finding).where(Finding.rule_id == "weak-cipher-suites")) == 2
    assert outcome.stats["findings"] == count(db, Finding)  # 수집한 건수 == 저장된 행 수


def test_stage_failure_is_isolated(db, lab):
    outcome = run(db, new_job(db, lab), FakeRunner(fail={"httpx"}))
    assert outcome.status == "partial" and "httpx" in outcome.stats["stage_errors"]
    assert count(db, Service) == 4 and count(db, WebEndpoint) == 0
    assert count(db, Certificate) == 1  # tlsx는 nmap의 tunnel=ssl 정보로 계속 진행


def test_naabu_failure_fails_scan(db, lab):
    outcome = run(db, new_job(db, lab), FakeRunner(fail={"naabu"}))
    assert outcome.status == "failed" and outcome.error.startswith("naabu")
    assert count(db, Host) == 0


def test_cancel_between_stages_keeps_partial_results(db, lab):
    runner = FakeRunner()
    outcome = run(db, new_job(db, lab), runner, should_cancel=lambda: "naabu" in runner.tools())
    assert outcome.status == "cancelled"
    assert runner.tools() == ["naabu"] and count(db, Service) == 4


def test_worker_rechecks_scope_and_drops_ips(db, lab):
    """대상 등록 뒤 스코프가 바뀌면 워커가 IP 단위로 걸러낸다 (이중 검사)."""
    db.add(ScopeRuleModel(cidr="172.30.0.12/32", type="deny"))
    db.commit()
    runner = FakeRunner()
    outcome = run(db, new_job(db, lab), runner)
    assert "172.30.0.12" not in runner.inputs["naabu"]
    # naabu fixture에 .12가 있어도 그건 '도구가 돌려준 값'일 뿐. 입력에서 제외된 것이 핵심
    audit = db.scalars(select(AuditLog).where(AuditLog.action == "scan.targets_dropped")).one()
    assert audit.detail["sample"] == ["172.30.0.12"] and audit.actor == "system:worker"
    assert outcome.stats["targets"] == 5


def test_scope_removed_entirely_fails_scan(db, lab):
    db.query(ScopeRuleModel).delete()
    db.commit()
    runner = FakeRunner()
    outcome = run(db, new_job(db, lab), runner)
    assert outcome.status == "failed" and outcome.error.startswith("scope_empty")
    assert runner.calls == []  # 어떤 도구도 실행되지 않음


def test_policy_recheck_in_worker(db, lab, monkeypatch):
    monkeypatch.setenv("SCAN_ALLOW_PRIVATE", "false")
    get_settings.cache_clear()
    runner = FakeRunner()
    outcome = run(db, new_job(db, lab), runner)
    assert outcome.status == "failed" and "non_public_range" in outcome.error and runner.calls == []
