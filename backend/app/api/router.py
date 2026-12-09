"""보호 API 라우터. 여기에 붙는 모든 HTTP 라우트는 라우터 레벨에서 인증을 강제하고,
각 라우트는 require_role(...)로 최소 역할을 선언한다 (tests/test_permissions.py가 누락을 잡는다)."""

from fastapi import APIRouter, Depends

from app.api.routes import assets, audit_logs, auth_config, aws, exports, me, overview, scans, scope, settings, targets, users
from app.core.security import get_current_principal

api_router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_current_principal)])
api_router.include_router(me.router)
api_router.include_router(scope.router)
api_router.include_router(targets.router)
api_router.include_router(targets.schedule_router)
api_router.include_router(scans.router)
api_router.include_router(assets.router)
api_router.include_router(overview.router)
api_router.include_router(exports.router)
api_router.include_router(settings.router)
api_router.include_router(aws.router)
api_router.include_router(users.router)
api_router.include_router(audit_logs.router)

# 인증 전에 필요한 공개 설정 (로그인 화면). 비밀값 없음.
public_router = auth_config.router

# WebSocket은 HTTPBearer dependency를 쓸 수 없어 별도 라우터. 핸들러 안에서 같은 authenticate_token으로 인증한다.
ws_router = APIRouter(prefix="/api/v1")
ws_router.include_router(scans.ws_router)
