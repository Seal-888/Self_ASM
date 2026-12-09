"""스캔 API → (Celery 대신 직접 실행한) 워커 태스크 → 조회 API까지."""

import pytest
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from app.core.config import get_settings
from app.models import AuditLog
from app.worker import pipeline
from tests.conftest import TEST_TOKEN
from tests.fake_tools import FX, FakeRunner


@pytest.fixture
def lab_api(api, monkeypatch):
    monkeypatch.setenv("SCAN_ALLOW_PRIVATE", "true")
    monkeypatch.setenv("NMAP_SERVICES_PATH", str(FX / "nmap-services.sample"))
    get_settings.cache_clear()
    monkeypatch.setattr(pipeline, "TOOL_RUNNER", FakeRunner())
    assert api.post("/api/v1/scope", json={"cidr": "172.30.0.0/24", "type": "allow"}).status_code == 201
    target = api.post("/api/v1/targets", json={"value": "172.30.0.8/29", "label": "lab"}).json()
    return api, target


def start_scan(api, target_id, profile="quick"):
    r = api.post("/api/v1/scans", json={"target_id": target_id, "profile": profile})
    assert r.status_code == 202, r.text
    return r.json()


def run_worker(job_id):
    from app.worker.tasks import run_scan

    return run_scan(job_id)


def test_scan_lifecycle(lab_api, enqueued, db):
    api, target = lab_api
    job = start_scan(api, target["id"])
    assert job["status"] == "queued" and job["target_value"] == "172.30.0.8/29"
    assert enqueued["jobs"] == [job["id"]]
    assert api.get(f"/api/v1/scans/{job['id']}").json()["progress"]["status"] == "queued"

    # 같은 대상 동시 스캔 금지
    dup = api.post("/api/v1/scans", json={"target_id": target["id"], "profile": "quick"})
    assert dup.status_code == 409 and dup.json()["detail"]["code"] == "scan_active"

    assert run_worker(job["id"]) == "succeeded"
    done = api.get(f"/api/v1/scans/{job['id']}").json()
    assert done["status"] == "succeeded" and done["progress"]["percent"] == 100
    stages = done["progress"]["stages"]
    assert stages["naabu"]["status"] == "done" and stages["naabu"]["open_ports"] == 4
    assert stages["nuclei"]["status"] == "skipped"  # quick
    assert done["stats"]["open_ports"] == 4 and done["started_at"] and done["finished_at"]
    assert run_worker(job["id"]) == "succeeded"  # 재전달돼도 다시 실행하지 않음

    assert api.get("/api/v1/scans", params={"target_id": target["id"]}).json()["total"] == 1
    assert "scan.create" in db.scalars(select(AuditLog.action)).all()


def test_scan_rejected_when_scope_removed_after_target_creation(lab_api):
    api, target = lab_api
    rule_id = api.get("/api/v1/scope").json()[0]["id"]
    api.delete(f"/api/v1/scope/{rule_id}")
    r = api.post("/api/v1/scans", json={"target_id": target["id"], "profile": "quick"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "scope_not_allowed"


def test_cancel_queued_scan(lab_api, enqueued, db):
    api, target = lab_api
    job = start_scan(api, target["id"])
    r = api.post(f"/api/v1/scans/{job['id']}/cancel")
    assert r.status_code == 202 and r.json()["status"] == "cancelled"
    assert enqueued["revoked"] == [f"task-{job['id']}"]
    assert run_worker(job["id"]) == "cancelled"  # 워커가 받아도 실행하지 않음
    assert api.post(f"/api/v1/scans/{job['id']}/cancel").status_code == 409
    audit = db.scalars(select(AuditLog).where(AuditLog.action == "scan.cancel")).one()
    assert audit.detail == {"status_before": "queued"}


def test_cancel_running_scan_sets_flag(lab_api, db, fake_redis):
    from app.models import ScanJob
    from app.worker.progress import is_cancel_requested

    api, target = lab_api
    job = start_scan(api, target["id"])
    db.get(ScanJob, job["id"]).status = "running"
    db.commit()
    r = api.post(f"/api/v1/scans/{job['id']}/cancel").json()
    assert r["status"] == "running" and r["cancel_requested"] is True
    assert is_cancel_requested(fake_redis, job["id"])


def test_unknown_target_and_scan(api):
    assert api.post("/api/v1/scans", json={"target_id": 999, "profile": "quick"}).status_code == 404
    assert api.get("/api/v1/scans/999").status_code == 404
    assert api.post("/api/v1/scans", json={"target_id": 1, "profile": "turbo"}).status_code == 422


def test_hosts_and_findings_after_scan(lab_api, db):
    api, target = lab_api
    run_worker(start_scan(api, target["id"])["id"])

    hosts = api.get("/api/v1/hosts").json()
    assert hosts["total"] == 3
    top = hosts["items"][0]  # 위험도 순
    assert (top["ip"], top["risk_score"], top["max_severity"], top["open_ports"]) == ("172.30.0.12", 40, "critical", 1)
    assert api.get("/api/v1/hosts", params={"min_risk": 10}).json()["total"] == 2
    assert api.get("/api/v1/hosts", params={"cidr": "172.30.0.10/31"}).json()["total"] == 2
    assert api.get("/api/v1/hosts", params={"ip": "not-ip"}).status_code == 422

    web = next(h for h in hosts["items"] if h["ip"] == "172.30.0.10")
    detail = api.get(f"/api/v1/hosts/{web['id']}").json()
    by_port = {s["port"]: s for s in detail["services"]}
    assert set(by_port) == {80, 443}
    assert by_port[443]["certificates"][0]["tls_versions"] == ["tls10", "tls11", "tls12", "tls13"]
    assert by_port[443]["web_endpoints"][0]["url"] == "https://172.30.0.10:443"
    assert [f["severity"] for f in detail["findings"]] == ["medium", "low", "low"]

    # findings: 필터 + 페이지네이션 + 정렬
    all_f = api.get("/api/v1/findings").json()
    assert all_f["total"] == 5 and all_f["items"][0]["severity"] == "critical"
    page = api.get("/api/v1/findings", params={"limit": 2, "offset": 2}).json()
    assert len(page["items"]) == 2 and page["offset"] == 2
    lows = api.get("/api/v1/findings", params=[("severity", "low"), ("severity", "medium")]).json()
    assert lows["total"] == 4
    assert api.get("/api/v1/findings", params={"ip": "172.30.0.12"}).json()["total"] == 1
    assert api.get("/api/v1/findings", params={"q": "TLS"}).json()["total"] >= 2
    assert api.get("/api/v1/findings", params={"q": "%"}).json()["total"] == 0  # LIKE 와일드카드 이스케이프


def test_finding_status_change_audited_and_updates_risk(lab_api, db):
    api, target = lab_api
    run_worker(start_scan(api, target["id"])["id"])
    crit = api.get("/api/v1/findings", params={"severity": "critical"}).json()["items"][0]
    r = api.patch(f"/api/v1/findings/{crit['id']}", json={"status": "accepted", "note": "의도된 노출 (랩)"})
    assert r.status_code == 200 and r.json()["status"] == "accepted" and r.json()["status_note"] == "의도된 노출 (랩)"
    assert api.get(f"/api/v1/hosts/{crit['host_id']}").json()["risk_score"] == 0
    assert api.get("/api/v1/findings", params={"status": "open"}).json()["total"] == 4
    assert api.patch(f"/api/v1/findings/{crit['id']}", json={"status": "wontfix"}).status_code == 422
    audit = db.scalars(select(AuditLog).where(AuditLog.action == "finding.status")).one()
    assert audit.detail["from"] == "open" and audit.detail["to"] == "accepted"


# ── WebSocket ──
def anon_client():
    from fastapi.testclient import TestClient

    from app.main import create_app

    return TestClient(create_app())  # 인증 헤더 없는 클라이언트


def test_ws_requires_auth(lab_api):
    api, target = lab_api
    job = start_scan(api, target["id"])
    assert "authorization" not in {k.lower() for k in anon_client().headers}
    with anon_client().websocket_connect(f"/api/v1/ws/scans/{job['id']}") as ws:
        ws.send_json({"token": "wrong"})
        with pytest.raises(WebSocketDisconnect) as e:
            ws.receive_json()
    assert e.value.code == 1008


def test_ws_streams_progress_with_header_or_first_message(lab_api):
    client = anon_client()
    api, target = lab_api
    job = start_scan(api, target["id"])
    run_worker(job["id"])
    with client.websocket_connect(f"/api/v1/ws/scans/{job['id']}", headers={"Authorization": f"Bearer {TEST_TOKEN}"}) as ws:
        msg = ws.receive_json()
        assert msg["status"] == "succeeded" and msg["progress"]["percent"] == 100
        with pytest.raises(WebSocketDisconnect) as e:
            ws.receive_json()
        assert e.value.code == 1000  # 종료된 스캔이면 마지막 상태를 보내고 닫음
    with client.websocket_connect(f"/api/v1/ws/scans/{job['id']}") as ws:
        ws.send_json({"token": TEST_TOKEN})
        assert ws.receive_json()["scan_id"] == job["id"]
