"""호스트 위험 점수 산식 (docs/DECISIONS.md D-035).

    raw   = Σ open finding 가중치 + min(EXPOSURE_CAP, Σ 열린 포트 노출 가중치)
    score = max(floor(최고 심각도), round(100 × (1 − e^(−raw / SCALE))))      # 0~100

- 지수 정규화: raw가 커질수록 100에 수렴한다. 선형 합의 상한 자르기와 달리 큰 값끼리도 순서가 유지된다.
- 심각도 바닥값: Low finding 여러 개의 합이 Critical 하나보다 높아지는 역전을 막는다.
"""

from __future__ import annotations

import math
from collections.abc import Iterable

SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}
SEVERITY_FLOOR = {"critical": 70, "high": 50, "medium": 25, "low": 5, "info": 0}
SCALE = 40.0
EXPOSURE_CAP = 30

# 인터넷에 열려 있으면 그 자체로 위험한 관리/데이터 서비스 포트
SENSITIVE_PORTS = frozenset({
    21, 23, 135, 139, 445, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 5984, 6379,
    9200, 9300, 11211, 27017, 27018, 50070, 2379, 8086, 9042, 5601, 15672, 4369,
})  # fmt: skip
WEB_PORTS = frozenset({80, 443, 8080, 8443})
PORT_WEIGHT_SENSITIVE = 10
PORT_WEIGHT_WEB = 1
PORT_WEIGHT_OTHER = 3


def port_weight(port: int) -> int:
    if port in SENSITIVE_PORTS:
        return PORT_WEIGHT_SENSITIVE
    if port in WEB_PORTS:
        return PORT_WEIGHT_WEB
    return PORT_WEIGHT_OTHER


def exposure(ports: Iterable[int]) -> int:
    return min(EXPOSURE_CAP, sum(port_weight(p) for p in ports))


def host_score(open_finding_severities: Iterable[str], open_ports: Iterable[int]) -> int:
    sevs = list(open_finding_severities)
    raw = sum(SEVERITY_WEIGHT.get(s, 0) for s in sevs) + exposure(open_ports)
    score = round(100 * (1 - math.exp(-raw / SCALE)))
    floor = max((SEVERITY_FLOOR.get(s, 0) for s in sevs), default=0)
    return max(0, min(100, max(floor, score)))
