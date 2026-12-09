import ipaddress
from datetime import UTC, datetime
from pathlib import Path

from app.scanners.parsers import parse_httpx, parse_naabu, parse_nmap_xml, parse_nuclei, parse_tlsx

FX = Path(__file__).parent / "fixtures"
ip = ipaddress.ip_address


def read(name: str) -> str:
    return (FX / name).read_text()


def test_naabu_real_output():
    ports = parse_naabu(read("naabu.jsonl"))
    assert {(str(p.ip), p.port) for p in ports} == {
        ("172.30.0.10", 80), ("172.30.0.10", 443), ("172.30.0.11", 8080), ("172.30.0.12", 6379),
    }  # fmt: skip
    assert all(p.protocol == "tcp" for p in ports)


def test_naabu_robustness():
    text = "\n".join(
        [
            '{"ip":"1.2.3.4","port":80,"protocol":"tcp"}',
            '{"ip":"1.2.3.4","port":80,"protocol":"tcp"}',  # 중복
            '{"ip":"1.2.3.4","port":{"Port":443,"Protocol":0}}',  # 구버전 형식
            '{"ip":"bad-ip","port":22}',
            '{"ip":"1.2.3.4","port":70000}',
            "[INF] banner line",
            "{broken json",
        ]
    )
    assert [(str(p.ip), p.port) for p in parse_naabu(text)] == [("1.2.3.4", 80), ("1.2.3.4", 443)]


def test_nmap_real_output_web():
    svcs = {s.port: s for s in parse_nmap_xml(read("nmap_lab_web.xml"))}
    assert svcs[80].service == "http" and svcs[80].product == "nginx" and svcs[80].version == "1.27.5"
    assert svcs[443].tunnel == "ssl"
    assert svcs[80].ip == ip("172.30.0.10")


def test_nmap_real_output_redis():
    (svc,) = parse_nmap_xml(read("nmap_lab_redis.xml"))
    assert (svc.port, svc.service, svc.product) == (6379, "redis", "Redis key-value store")


def test_nmap_ignores_closed_and_empty():
    xml = """<nmaprun><host><address addr="1.2.3.4" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="22"><state state="closed"/></port>
      <port protocol="tcp" portid="80"><state state="open"/></port></ports></host></nmaprun>"""
    assert [(s.port, s.service) for s in parse_nmap_xml(xml)] == [(80, None)]
    assert parse_nmap_xml("") == []


def test_httpx_real_output_prefers_https_on_tls_port():
    eps = parse_httpx(read("httpx.jsonl"))
    urls = sorted(e.url for e in eps)
    # 443 포트의 http 시도(400 "plain HTTP request was sent to HTTPS port")는 버린다
    assert urls == ["http://172.30.0.10:80", "http://172.30.0.11:8080", "https://172.30.0.10:443"]
    tls = next(e for e in eps if e.scheme == "https")
    assert (tls.status_code, tls.title, tls.server) == (200, "ASM Lab Web (TLS)", "nginx/1.27.5")
    assert tls.technologies == ["Nginx:1.27.5"] and tls.port == 443


def test_tlsx_real_output():
    (c,) = parse_tlsx(read("tlsx.jsonl"), now=datetime(2026, 12, 9, tzinfo=UTC))
    assert (str(c.ip), c.port) == ("172.30.0.10", 443)
    assert c.tls_versions == ["tls10", "tls11", "tls12", "tls13"]
    assert c.self_signed and not c.expired
    assert c.not_after == datetime(2026, 12, 19, 1, 43, 8, tzinfo=UTC)
    assert len(c.fingerprint_sha256) == 64 and c.sans == ["lab-web.asm.local"]


def test_tlsx_marks_expired_by_date():
    (c,) = parse_tlsx(read("tlsx.jsonl"), now=datetime(2027, 1, 1, tzinfo=UTC))
    assert c.expired


def test_nuclei_real_output_drops_noise_info():
    fs = parse_nuclei(read("nuclei.jsonl"), keep_info_tags={"panel", "eol"})
    ids = {f.rule_id for f in fs}
    assert {"self-signed-ssl", "weak-cipher-suites"} <= ids  # low
    assert "nginx-eol" in ids  # info이지만 eol 태그라 보관
    assert not ids & {"tech-detect", "waf-detect", "nginx-version", "http-missing-security-headers"}
    weak = [f for f in fs if f.rule_id == "weak-cipher-suites"]
    assert {(str(f.ip), f.port, f.severity, f.source) for f in weak} == {("172.30.0.10", 443, "low", "nuclei")}
    # 매처별 결과(tls-1.0, tls-1.1)는 서로 다른 finding으로 남아야 한다 (실제 스캔에서 하나로 합쳐지던 버그)
    assert sorted(f.title for f in weak) == ["Weak Cipher Suites Detection (tls-1.0)", "Weak Cipher Suites Detection (tls-1.1)"]
    assert len({f.dedupe_key for f in weak}) == 2


def test_nuclei_synthetic_panel_and_robustness():
    fs = parse_nuclei(read("nuclei_panel_synthetic.jsonl"), keep_info_tags={"panel"})
    by_id = {f.rule_id: f for f in fs}
    assert set(by_id) == {"grafana-detect", "CVE-2099-0001"}
    assert by_id["grafana-detect"].evidence["tags"] == ["panel", "grafana", "detect"]
    # ip 필드가 없으면 matched-at URL에서 복원
    assert str(by_id["CVE-2099-0001"].ip) == "203.0.113.20" and by_id["CVE-2099-0001"].port == 3000
