from datetime import datetime

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.api.deps import DB, AppSettings, ClientIP
from app.core.security import CurrentPrincipal
from app.models import AppSetting
from app.services import scan_settings as ss
from app.services.audit import audit

router = APIRouter(prefix="/settings", tags=["settings"])

L = ss.HARD_LIMITS


class ScanRates(BaseModel):
    naabu_rate: int = Field(ge=L["naabu_rate"].min, le=L["naabu_rate"].max)
    naabu_concurrency: int = Field(ge=L["naabu_concurrency"].min, le=L["naabu_concurrency"].max)
    nuclei_rate_limit: int = Field(ge=L["nuclei_rate_limit"].min, le=L["nuclei_rate_limit"].max)
    nuclei_concurrency: int = Field(ge=L["nuclei_concurrency"].min, le=L["nuclei_concurrency"].max)


class RateLimit(BaseModel):
    min: int
    max: int
    description: str


class ScanPolicy(BaseModel):
    """.env에서만 바꿀 수 있는 정책 (읽기 전용 표시)."""

    max_ipv4_prefix: int
    max_ipv6_prefix: int
    allow_private: bool
    nuclei_exclude_tags: list[str]
    naabu_scan_type: str


class ScanSettingsOut(BaseModel):
    effective: ScanRates
    defaults: ScanRates
    overridden: bool
    limits: dict[str, RateLimit]
    policy: ScanPolicy
    updated_by: str | None = None
    updated_at: datetime | None = None


def _out(db: DB, settings: AppSettings) -> ScanSettingsOut:
    row = db.get(AppSetting, ss.SCAN_RATES_KEY)
    return ScanSettingsOut(
        effective=ScanRates(**ss.effective_rates(db, settings)),
        defaults=ScanRates(**ss.env_defaults(settings)),
        overridden=row is not None,
        limits={k: RateLimit(min=v.min, max=v.max, description=v.description) for k, v in L.items()},
        policy=ScanPolicy(
            max_ipv4_prefix=settings.scan_max_ipv4_prefix,
            max_ipv6_prefix=settings.scan_max_ipv6_prefix,
            allow_private=settings.scan_allow_private,
            nuclei_exclude_tags=settings.nuclei_excluded_tags,
            naabu_scan_type=settings.naabu_scan_type,
        ),
        updated_by=row.updated_by if row else None,
        updated_at=row.updated_at if row else None,
    )


@router.get("/scan", response_model=ScanSettingsOut)
def get_scan_settings(db: DB, settings: AppSettings) -> ScanSettingsOut:
    return _out(db, settings)


@router.put("/scan", response_model=ScanSettingsOut)
def put_scan_settings(body: ScanRates, db: DB, settings: AppSettings, principal: CurrentPrincipal, ip: ClientIP) -> ScanSettingsOut:
    """다음에 시작하는 스캔부터 적용된다(실행 중인 스캔에는 영향 없음)."""
    before = ss.effective_rates(db, settings)
    ss.save_overrides(db, body.model_dump(), principal.subject)
    audit(db, actor=principal.subject, action="settings.scan_rates", object_type="settings", object_id=ss.SCAN_RATES_KEY,
          detail={"from": before, "to": body.model_dump()}, client_ip=ip)  # fmt: skip
    db.commit()
    return _out(db, settings)


@router.delete("/scan", response_model=ScanSettingsOut)
def reset_scan_settings(db: DB, settings: AppSettings, principal: CurrentPrincipal, ip: ClientIP) -> ScanSettingsOut:
    """저장된 값을 지우고 .env 기본값으로 되돌린다."""
    ss.reset_overrides(db)
    audit(db, actor=principal.subject, action="settings.scan_rates_reset", object_type="settings",
          object_id=ss.SCAN_RATES_KEY, client_ip=ip)  # fmt: skip
    db.commit()
    return _out(db, settings)
