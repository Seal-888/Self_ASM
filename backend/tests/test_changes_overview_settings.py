"""Phase 2: 변화 감지(changes), Overview 집계, 스캔 속도 설정."""

from collections import Counter

from sqlalchemy import select

from app.core.config import get_settings
from app.models import AuditLog, Change, Finding, Host
from app.services.scan_settings import HARD_LIMITS
from tests.fake_tools import FX, FakeRunner
from tests.test_api_scans_assets import run_worker, start_scan
from tests.test_pipeline_integration import new_job, run


def change_types(db, job_id=None) -> Counter:
    q = select(Change.change_type)
    if job_id is not None:
        q = q.where(Change.scan_job_id == job_id)
    return Counter(db.scalars(q))


# ── 변화 감지 (이전 성공 스캔과 스냅샷 diff) ──
def test_first_scan_records_baseline(db, lab):
    job = new_job(db, lab)
    run(db, job, FakeRunner())
    assert change_types(db, job.id) == {"new_host": 3, "new_port": 4, "new_finding": 5}
    assert all(d.get("baseline") is True for d in db.scalars(select(Change.detail)))
    crit = Change.detail["severity"].astext == "critical"
    detail = db.scalars(select(Change.detail).where(Change.change_type == "new_finding", crit)).one()
    assert detail["ip"] == "172.30.0.12" and detail["port"] == 6379


def test_identical_rescan_records_nothing(db, lab):
    run(db, new_job(db, lab), FakeRunner())
    job2 = new_job(db, lab)
    run(db, job2, FakeRunner())
    assert change_types(db, job2.id) == {}


def test_closed_port_resolves_its_finding_and_reopen_regresses(db, lab):
    run(db, new_job(db, lab), FakeRunner())
    naabu = "\n".join(line for line in (FX / "naabu.jsonl").read_text().splitlines() if '"port":6379' not in line)
    job2 = new_job(db, lab)
    run(db, job2, FakeRunner(naabu_override=naabu))
    assert change_types(db, job2.id) == {"closed_port": 1, "resolved_finding": 1}
    f = db.scalars(select(Finding).where(Finding.rule_id == "exposed-database")).one()
    assert f.status == "fixed" and f"#{job2.id}" in f.status_note
    resolved = db.scalars(select(Change.detail).where(Change.change_type == "resolved_finding")).one()
    assert resolved["reason"] == "port_closed"
    # 마지막 포트가 닫힌 호스트는 이번 스캔 결과에 없지만 점수는 다시 계산돼야 한다 (critical+6379 → 0)
    host = db.get(Host, f.host_id)
    db.refresh(host)
    assert host.risk_score == 0

    job3 = new_job(db, lab)
    run(db, job3, FakeRunner())
    assert change_types(db, job3.id) == {"new_host": 1, "new_port": 1, "new_finding": 1}  # 노출 호스트로 다시 등장
    db.refresh(f)
    assert f.status == "open"  # 다시 발견되면 재오픈
    db.refresh(host)
    assert host.risk_score == 71


def test_failed_or_cancelled_scan_is_not_a_baseline(db, lab):
    run(db, new_job(db, lab), FakeRunner())
    j2 = new_job(db, lab)
    run(db, j2, FakeRunner(), should_cancel=lambda: True)
    assert j2.status == "cancelled"
    j3 = new_job(db, lab)
    run(db, j3, FakeRunner())
    assert change_types(db, j3.id) == {}  # 비교 기준은 취소된 j2가 아니라 성공한 첫 스캔


# ── Overview / changes API ──
def test_overview_empty(api):
    r = api.get("/api/v1/overview")
    assert r.status_code == 200
    body = r.json()
    assert body["hosts"] == 0 and body["open_ports"] == 0 and body["recent_changes"] == [] and body["top_hosts"] == []
    assert body["findings_by_severity"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def test_overview_after_scan(lab_api):
    api, target = lab_api
    run_worker(start_scan(api, target["id"])["id"])
    body = api.get("/api/v1/overview").json()
    assert body["hosts"] == 3 and body["exposed_hosts"] == 3 and body["open_ports"] == 4
    assert body["findings_by_severity"] == {"critical": 1, "high": 0, "medium": 1, "low": 3, "info": 0}
    assert body["open_findings"] == 5
    assert [h["ip"] for h in body["top_hosts"]] == ["172.30.0.12", "172.30.0.10", "172.30.0.11"]
    assert len(body["recent_changes"]) == 5
    assert body["scans_by_status"] == {"succeeded": 1} and body["last_scan_at"]

    page = api.get("/api/v1/changes", params={"change_type": "new_host"}).json()
    assert page["total"] == 3 and {c["detail"]["ip"] for c in page["items"]} == {"172.30.0.10", "172.30.0.11", "172.30.0.12"}


# ── 스캔 속도 설정 ──
def test_scan_settings_defaults_from_env(api):
    body = api.get("/api/v1/settings/scan").json()
    assert body["overridden"] is False
    assert body["effective"] == body["defaults"] == {"naabu_rate": 300, "naabu_concurrency": 25,
                                                      "nuclei_rate_limit": 50, "nuclei_concurrency": 10}  # fmt: skip
    assert body["limits"]["naabu_rate"]["max"] == HARD_LIMITS["naabu_rate"].max
    assert "intrusive" in body["policy"]["nuclei_exclude_tags"]


def test_scan_settings_update_validate_audit_reset(api, db):
    new = {"naabu_rate": 100, "naabu_concurrency": 10, "nuclei_rate_limit": 20, "nuclei_concurrency": 5}
    r = api.put("/api/v1/settings/scan", json=new)
    assert r.status_code == 200 and r.json()["effective"] == new and r.json()["overridden"] is True
    assert r.json()["updated_by"] == "break-glass"

    too_fast = new | {"naabu_rate": HARD_LIMITS["naabu_rate"].max + 1}
    assert api.put("/api/v1/settings/scan", json=too_fast).status_code == 422
    assert api.put("/api/v1/settings/scan", json=new | {"nuclei_concurrency": 0}).status_code == 422

    actions = db.scalars(select(AuditLog.action).where(AuditLog.object_type == "settings")).all()
    assert actions == ["settings.scan_rates"]

    r = api.delete("/api/v1/settings/scan")
    assert r.json()["overridden"] is False and r.json()["effective"]["naabu_rate"] == 300


def test_worker_uses_saved_rates(lab_api, monkeypatch):
    from app.worker import pipeline

    api, target = lab_api
    runner = FakeRunner()
    monkeypatch.setattr(pipeline, "TOOL_RUNNER", runner)
    api.put("/api/v1/settings/scan", json={"naabu_rate": 77, "naabu_concurrency": 7, "nuclei_rate_limit": 9, "nuclei_concurrency": 3})
    run_worker(start_scan(api, target["id"])["id"])
    naabu = next(a for a in runner.calls if a[0] == "naabu")
    assert naabu[naabu.index("-rate") + 1] == "77" and naabu[naabu.index("-c") + 1] == "7"
    httpx = next(a for a in runner.calls if a[0] == "httpx")
    assert httpx[httpx.index("-rate-limit") + 1] == "9"


def test_env_value_above_hard_limit_is_clamped(api, monkeypatch):
    monkeypatch.setenv("NAABU_RATE", "4000")
    get_settings.cache_clear()
    assert api.get("/api/v1/settings/scan").json()["effective"]["naabu_rate"] == HARD_LIMITS["naabu_rate"].max
