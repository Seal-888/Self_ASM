"""스캔 속도 기본값. .env 값이 기본이고, 대시보드에서 저장한 값이 있으면 그것을 쓴다.

어느 경로로 들어오든 HARD_LIMITS를 넘을 수 없다(보수적 상한). 상한을 올리려면 코드 변경이 필요하다.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import AppSetting

SCAN_RATES_KEY = "scan_rates"


@dataclass(frozen=True)
class Limit:
    min: int
    max: int
    description: str


HARD_LIMITS: dict[str, Limit] = {
    "naabu_rate": Limit(1, 1000, "naabu 초당 패킷 수"),
    "naabu_concurrency": Limit(1, 100, "naabu 동시 워커 수"),
    "nuclei_rate_limit": Limit(1, 150, "nuclei/httpx 초당 요청 수"),
    "nuclei_concurrency": Limit(1, 50, "nuclei 동시 템플릿 수"),
}


def env_defaults(settings: Settings) -> dict[str, int]:
    return {k: min(getattr(settings, k), HARD_LIMITS[k].max) for k in HARD_LIMITS}


def stored_overrides(db: Session) -> dict[str, int]:
    row = db.get(AppSetting, SCAN_RATES_KEY)
    if row is None:
        return {}
    return {k: int(v) for k, v in row.value.items() if k in HARD_LIMITS}


def effective_rates(db: Session, settings: Settings) -> dict[str, int]:
    rates = env_defaults(settings) | stored_overrides(db)
    return {k: max(HARD_LIMITS[k].min, min(HARD_LIMITS[k].max, v)) for k, v in rates.items()}


def apply_rates(db: Session, settings: Settings) -> Settings:
    """워커가 스캔 시작 시 호출: 저장된 속도 값을 반영한 Settings 사본."""
    return settings.model_copy(update=effective_rates(db, settings))


def save_overrides(db: Session, values: dict[str, Any], actor: str) -> None:
    row = db.get(AppSetting, SCAN_RATES_KEY)
    if row is None:
        db.add(AppSetting(key=SCAN_RATES_KEY, value=values, updated_by=actor))
    else:
        row.value = values
        row.updated_by = actor


def reset_overrides(db: Session) -> None:
    row = db.get(AppSetting, SCAN_RATES_KEY)
    if row is not None:
        db.delete(row)
