"""스캔 프로파일별 포트 목록.

naabu의 top-100에는 6379, 27017, 9200, 2375, 10250 같은 고위험 포트가 빠져 있다. 그래서 포트 목록은 직접 관리한다.
- quick: 큐레이션 목록 ∪ 규칙 엔진이 보는 포트
- standard: nmap-services 빈도 상위 1000 ∪ quick
- deep: 전체 (None)
목록을 명시하면 이번 스캔에서 '확인한 포트'를 정확히 알 수 있어, 닫힌 포트를 판정할 수 있다.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

CURATED_QUICK: frozenset[int] = frozenset(
    {
        21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 500, 587, 636, 873,
        993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 2379, 2380, 3000, 3128, 3306,
        3389, 4040, 4369, 4443, 4848, 5000, 5001, 5432, 5601, 5672, 5900, 5984, 5985, 5986, 6000, 6379,
        6443, 7000, 7001, 7474, 8000, 8001, 8008, 8080, 8081, 8086, 8088, 8161, 8443, 8444, 8500, 8834,
        8888, 8983, 9000, 9001, 9042, 9090, 9092, 9093, 9100, 9200, 9300, 9443, 9999, 10000, 10250,
        10255, 11210, 11211, 15672, 27017, 27018, 28017, 50000, 61616,
    }
)  # fmt: skip


@lru_cache
def nmap_top_tcp_ports(services_path: str, n: int = 1000) -> tuple[int, ...]:
    """nmap-services의 open-frequency 순으로 상위 n개 TCP 포트 (nmap --top-ports와 같은 기준)."""
    entries: list[tuple[float, int]] = []
    for line in Path(services_path).read_text(encoding="utf-8", errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3 or not parts[1].endswith("/tcp"):
            continue
        try:
            entries.append((float(parts[2]), int(parts[1].split("/")[0])))
        except ValueError:
            continue
    entries.sort(key=lambda e: (-e[0], e[1]))
    return tuple(port for _, port in entries[:n])


def ports_for_profile(profile: str, *, rule_ports: set[int], nmap_services_path: str) -> list[int] | None:
    quick = set(CURATED_QUICK) | rule_ports
    if profile == "quick":
        return sorted(quick)
    if profile == "standard":
        return sorted(quick | set(nmap_top_tcp_ports(nmap_services_path)))
    if profile == "deep":
        return None
    raise ValueError(f"unknown profile: {profile}")


def to_port_spec(ports: list[int] | None) -> str:
    return "1-65535" if ports is None else ",".join(str(p) for p in ports)
