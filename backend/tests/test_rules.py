import ipaddress
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from app.rules.engine import RuleSet, evaluate, load_rules
from app.scanners.base import CertificateInfo, FindingInfo, OpenPort, ScanContext, ServiceInfo, StageResult, WebEndpointInfo

ip = ipaddress.ip_address
NOW = datetime(2026, 12, 9, tzinfo=UTC)
A, B = ip("203.0.113.1"), ip("203.0.113.2")


def ctx(**stages: StageResult) -> ScanContext:
    c = ScanContext(scan_job_id=1, profile="standard", targets=[A, B], ports=None)
    c.results.update(stages)
    return c


def ports(*pairs) -> StageResult:
    return StageResult("naabu", open_ports=[OpenPort(i, p) for i, p in pairs])


def rule_ids(findings) -> set[tuple[str, int | None]]:
    return {(f.rule_id, f.port) for f in findings}


def test_default_rules_load_and_cover_required_ports():
    rs = load_rules()
    required = {3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200, 2375, 2376, 10250, 6443, 22, 3389, 5900}
    assert required <= rs.watched_ports
    sev = {r.id: r.severity for r in rs.rules}
    assert sev["exposed-database"] == sev["exposed-container-orchestration"] == "critical"
    assert sev["exposed-remote-admin"] == sev["admin-panel-exposed"] == "high"
    assert sev["weak-tls-version"] == sev["certificate-expired"] == "medium"
    assert sev["certificate-expiring-soon"] == sev["http-only"] == "low"


@pytest.mark.parametrize("port", [3306, 5432, 1433, 1521, 6379, 11211, 27017, 9200])
def test_database_ports_critical(port):
    (f,) = [f for f in evaluate(ctx(naabu=ports((A, port))), load_rules(), now=NOW)]
    assert (f.rule_id, f.severity, f.port, f.source) == ("exposed-database", "critical", port, "rule")
    assert "remediation" in f.evidence


@pytest.mark.parametrize("port", [2375, 2376, 10250, 6443])
def test_container_ports_critical(port):
    fs = evaluate(ctx(naabu=ports((A, port))), load_rules(), now=NOW)
    assert ("exposed-container-orchestration", port) in rule_ids(fs)
    assert all(f.severity == "critical" for f in fs if f.rule_id == "exposed-container-orchestration")


@pytest.mark.parametrize("port", [22, 3389, 5900])
def test_remote_admin_high(port):
    assert rule_ids(evaluate(ctx(naabu=ports((A, port))), load_rules(), now=NOW)) == {("exposed-remote-admin", port)}


def test_service_name_matches_non_standard_port():
    c = ctx(naabu=ports((A, 16379)), nmap=StageResult("nmap", services=[ServiceInfo(A, 16379, service="redis")]))
    (f,) = evaluate(c, load_rules(), now=NOW)
    assert f.rule_id == "exposed-database" and f.evidence["matched_by"] == "service"


def test_ordinary_web_ports_produce_nothing():
    assert evaluate(ctx(naabu=ports((A, 443), (A, 80))), load_rules(), now=NOW) == []


def cert(**kw) -> CertificateInfo:
    base = {"ip": A, "port": 443, "fingerprint_sha256": "ab" * 32, "tls_versions": ["tls12", "tls13"],
            "not_after": NOW + timedelta(days=200)}  # fmt: skip
    return CertificateInfo(**{**base, **kw})


def tls(*certs) -> StageResult:
    return StageResult("tlsx", certificates=list(certs))


def test_weak_tls_medium():
    (f,) = evaluate(ctx(tlsx=tls(cert(tls_versions=["tls10", "tls12"]))), load_rules(), now=NOW)
    assert (f.rule_id, f.severity, f.evidence["weak_versions"]) == ("weak-tls-version", "medium", ["tls10"])


def test_expired_cert_medium_and_not_expiring_soon():
    fs = evaluate(ctx(tlsx=tls(cert(expired=True, not_after=NOW - timedelta(days=1)))), load_rules(), now=NOW)
    assert {f.rule_id for f in fs} == {"certificate-expired"}
    assert fs[0].severity == "medium"


@pytest.mark.parametrize(("days", "hit"), [(0, True), (29, True), (30, True), (31, False), (365, False)])
def test_expiring_soon_boundary(days, hit):
    fs = evaluate(ctx(tlsx=tls(cert(not_after=NOW + timedelta(days=days)))), load_rules(), now=NOW)
    assert (("certificate-expiring-soon", 443) in rule_ids(fs)) is hit


def test_self_signed_low():
    (f,) = evaluate(ctx(tlsx=tls(cert(self_signed=True))), load_rules(), now=NOW)
    assert (f.rule_id, f.severity) == ("certificate-self-signed", "low")


def web(i, port, scheme) -> WebEndpointInfo:
    return WebEndpointInfo(i, port, f"{scheme}://{i}:{port}", scheme=scheme)


def test_http_only_per_host():
    c = ctx(httpx=StageResult("httpx", web_endpoints=[web(A, 80, "http"), web(B, 80, "http"), web(B, 443, "https")]))
    fs = evaluate(c, load_rules(), now=NOW)
    assert [(str(f.ip), f.rule_id, f.severity) for f in fs] == [("203.0.113.1", "http-only", "low")]


def test_admin_panel_from_nuclei_tag():
    panel = FindingInfo(A, 3000, "nuclei", "grafana-detect", "Grafana Login Panel", "info",
                        evidence={"tags": ["panel", "grafana"], "matched_at": "https://a:3000/login"})  # fmt: skip
    (f,) = evaluate(ctx(nuclei=StageResult("nuclei", findings=[panel])), load_rules(), now=NOW)
    assert (f.rule_id, f.severity, f.evidence["template_id"]) == ("admin-panel-exposed", "high", "grafana-detect")


def test_custom_rules_file(tmp_path: Path):
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump({"rules": [{"id": "ftp-open", "title": "FTP", "severity": "medium", "type": "open_port", "ports": [21]}]}))
    rs = load_rules(str(p))
    assert rule_ids(evaluate(ctx(naabu=ports((A, 21))), rs, now=NOW)) == {("ftp-open", 21)}


def test_invalid_rule_rejected():
    with pytest.raises(ValueError):
        RuleSet.model_validate({"rules": [{"id": "x", "title": "t", "severity": "urgent", "type": "open_port"}]})
