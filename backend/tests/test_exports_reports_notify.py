"""Phase 3: CSV 내보내기, 스캔 리포트(HTML/PDF), Slack 알림, changes 필터."""

import csv
import io

import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.models import AuditLog, ScanReport
from app.reports import pdf as pdf_mod
from app.services import notify
from app.services.notify import build_message, findings_to_notify, notify_new_findings
from app.worker.diff import ChangeSpec
from tests.test_api_scans_assets import run_worker, start_scan


@pytest.fixture
def scanned(lab_api, monkeypatch):
    # 테스트 환경에는 WeasyPrint가 없으므로 변환기를 대체한다 (실제 PDF는 worker 이미지에서 검증)
    monkeypatch.setattr(pdf_mod, "html_to_pdf", lambda html: b"%PDF-1.7 fake " + html[:20].encode())
    api, target = lab_api
    scan = start_scan(api, target["id"])
    run_worker(scan["id"])
    return api, target, scan


def read_csv(r):
    assert r.headers["content-type"].startswith("text/csv")
    assert r.content.startswith("﻿".encode())
    return list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))


def test_findings_csv_uses_list_filters(scanned, db):
    api, *_ = scanned
    rows = read_csv(api.get("/api/v1/export/findings.csv"))
    assert rows[0][:4] == ["id", "severity", "status", "title"] and len(rows) == 6
    assert rows[1][1] == "critical"  # 목록과 같은 정렬
    crit = read_csv(api.get("/api/v1/export/findings.csv", params={"severity": "critical"}))
    assert len(crit) == 2 and crit[1][4] == "172.30.0.12"
    assert "attachment" in api.get("/api/v1/export/findings.csv").headers["content-disposition"]
    assert db.scalar(select(AuditLog.detail).where(AuditLog.action == "export.findings"))["rows"] == 5


def test_hosts_csv(scanned):
    api, *_ = scanned
    rows = read_csv(api.get("/api/v1/export/hosts.csv", params={"sort": "ip"}))
    assert [r[0] for r in rows[1:]] == ["172.30.0.10", "172.30.0.11", "172.30.0.12"]
    assert "6379/tcp redis" in rows[3][5]


def test_csv_formula_injection_is_neutralized():
    from app.api.routes.exports import safe_cell

    assert safe_cell('=HYPERLINK("http://x")').startswith("'=")
    assert safe_cell("-1+1") == "'-1+1" and safe_cell("@SUM(A1)") == "'@SUM(A1)"
    assert safe_cell("normal") == "normal" and safe_cell(None) == "" and safe_cell(["a", "b"]) == "a; b"


def test_report_html_and_pdf(scanned, db, enqueued):
    api, target, scan = scanned
    r = api.get(f"/api/v1/scans/{scan['id']}/report.html")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    html = r.text
    assert f"스캔 요약 리포트 #{scan['id']}" in html and "172.30.0.8/29" in html
    assert "데이터베이스/캐시 서비스가 인터넷에 노출됨" in html and "첫 스캔(기준선)" in html
    assert "<script" not in html
    assert "default-src 'none'" in r.headers["content-security-policy"] and "sandbox" in r.headers["content-security-policy"]

    # worker가 스캔 직후 PDF 생성
    assert api.get(f"/api/v1/scans/{scan['id']}/report").json()["status"] == "ready"
    pdf = api.get(f"/api/v1/scans/{scan['id']}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and pdf.headers["content-type"] == "application/pdf"

    r = api.post(f"/api/v1/scans/{scan['id']}/report")
    assert r.status_code == 202 and enqueued["reports"] == [scan["id"]]
    assert api.get(f"/api/v1/scans/{scan['id']}/report.pdf").json()["detail"]["code"] == "report_not_ready"


def test_report_html_escapes_untrusted_titles(scanned, db):
    from app.models import Finding

    api, _, scan = scanned
    f = db.scalars(select(Finding)).first()
    f.title = "<img src=x onerror=alert(1)>"
    db.commit()
    html = api.get(f"/api/v1/scans/{scan['id']}/report.html").text
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_report_requires_finished_scan(lab_api):
    api, target = lab_api
    scan = start_scan(api, target["id"])
    assert api.get(f"/api/v1/scans/{scan['id']}/report.html").json()["detail"]["code"] == "scan_not_finished"
    assert api.get(f"/api/v1/scans/{scan['id']}/report").json()["status"] == "none"


def test_report_failure_is_recorded(lab_api, monkeypatch, db):
    def boom(html):
        raise OSError("no pango")

    monkeypatch.setattr(pdf_mod, "html_to_pdf", boom)
    api, target = lab_api
    scan = start_scan(api, target["id"])
    assert run_worker(scan["id"]) == "succeeded"  # 리포트 실패가 스캔을 실패시키지 않는다
    rep = db.get(ScanReport, scan["id"])
    assert rep.status == "failed" and "no pango" in rep.error


def test_changes_filters(scanned):
    api, target, scan = scanned
    page = api.get("/api/v1/changes", params={"change_type": "new_finding", "severity": "critical"}).json()
    assert page["total"] == 1 and page["items"][0]["target_value"] == "172.30.0.8/29"
    assert api.get("/api/v1/changes", params={"ip": "172.30.0.12"}).json()["total"] == 3  # host, port, finding
    assert api.get("/api/v1/changes", params={"include_baseline": False}).json()["total"] == 0
    assert api.get("/api/v1/changes", params={"target_id": target["id"]}).json()["total"] == 12


# ── Slack 알림 ──
def _new(sev, title="t", ip="203.0.113.5", port=443):
    return ChangeSpec("new_finding", "findings", 1, {"severity": sev, "title": title, "ip": ip, "port": port})


def test_findings_to_notify_threshold_and_order():
    ch = [_new("low"), _new("high", ip="203.0.113.9"), _new("critical"), ChangeSpec("new_port", "services", 1, {})]
    assert [d["severity"] for d in findings_to_notify(ch, "high")] == ["critical", "high"]
    assert [d["severity"] for d in findings_to_notify(ch, "critical")] == ["critical"]


def test_message_escapes_and_links():
    found = findings_to_notify([_new("critical", title="<!channel> <http://evil|click>")], "high")
    msg = build_message(7, "203.0.113.0/28", found, "https://asm.example.com/")
    body = msg["blocks"][1]["text"]["text"]
    assert "<!channel>" not in body and "&lt;!channel&gt;" in body
    assert "<https://asm.example.com/scans/7|스캔 #7 보기>" in body and "Critical 1" in msg["text"]


def test_notify_disabled_without_webhook(monkeypatch):
    sent = []
    assert notify_new_findings(get_settings(), 1, "t", [_new("critical")], post=lambda u, p: sent.append(p)) == 0 and not sent


def test_notify_sends_and_survives_errors(monkeypatch):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T000/B000/XXXX")
    get_settings.cache_clear()
    sent = []
    assert notify_new_findings(get_settings(), 1, "t", [_new("critical"), _new("low")], post=lambda u, p: sent.append((u, p))) == 1
    assert sent[0][0].startswith("https://hooks.slack.com/")

    def fail(u, p):
        raise OSError(f"connection to {u} failed")

    assert notify_new_findings(get_settings(), 1, "t", [_new("high")], post=fail) == 0


def test_webhook_url_must_be_slack(monkeypatch):
    from pydantic import ValidationError

    from app.core.config import Settings

    monkeypatch.setenv("SLACK_WEBHOOK_URL", "http://169.254.169.254/latest")
    with pytest.raises(ValidationError):
        Settings()


def test_worker_sends_slack_for_new_critical(lab_api, monkeypatch, db):
    monkeypatch.setattr(pdf_mod, "html_to_pdf", lambda html: b"%PDF")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T000/B000/XXXX")
    get_settings.cache_clear()
    posted = []
    monkeypatch.setattr(notify, "_post", lambda u, p: posted.append(p))
    api, target = lab_api
    run_worker(start_scan(api, target["id"])["id"])
    assert len(posted) == 1 and "Critical 1" in posted[0]["text"]
    assert db.scalar(select(AuditLog.detail).where(AuditLog.action == "notify.slack")) == {"findings": 1}
    run_worker(start_scan(api, target["id"])["id"])  # 같은 결과 재스캔 → 새 finding 없음 → 알림 없음
    assert len(posted) == 1
