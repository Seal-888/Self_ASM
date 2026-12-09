"""인증 전 공개 설정 (로그인 화면용). 비밀값·내부 주소는 넣지 않는다."""

from fastapi import APIRouter

from app.api.deps import AppSettings
from app.api.schemas import AuthConfig

router = APIRouter(prefix="/api/v1", tags=["auth"])


@router.get("/auth/config", response_model=AuthConfig)
def auth_config(settings: AppSettings) -> AuthConfig:
    return AuthConfig(
        oidc_enabled=settings.oidc_enabled and bool(settings.oidc_client_id),
        issuer=settings.oidc_issuer,
        client_id=settings.oidc_client_id,
        scope=settings.oidc_scope,
        break_glass_enabled=settings.break_glass_enabled,
    )
