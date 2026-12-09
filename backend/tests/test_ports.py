from pathlib import Path

from app.rules.engine import load_rules
from app.scanners.ports import nmap_top_tcp_ports, ports_for_profile, to_port_spec

SVC = str(Path(__file__).parent / "fixtures" / "nmap-services.sample")


def test_quick_includes_every_rule_port():
    rule_ports = load_rules().watched_ports
    quick = ports_for_profile("quick", rule_ports=rule_ports, nmap_services_path=SVC)
    assert rule_ports <= set(quick)
    assert {80, 443, 8080} <= set(quick)
    assert 80 <= len(quick) <= 150


def test_standard_is_top1000_plus_quick():
    top = nmap_top_tcp_ports(SVC)
    assert len(top) == 1000 and top[0] == 80  # nmap 기준 가장 흔한 TCP 포트
    std = ports_for_profile("standard", rule_ports={6379}, nmap_services_path=SVC)
    assert set(top) <= set(std) and 6379 in std and len(std) >= 1000


def test_deep_is_all_ports():
    assert ports_for_profile("deep", rule_ports=set(), nmap_services_path=SVC) is None
    assert to_port_spec(None) == "1-65535"
    assert to_port_spec([22, 80]) == "22,80"
