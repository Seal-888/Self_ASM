"""보호 API 라우터. 여기에 붙는 모든 HTTP 라우트는 라우터 레벨에서 인증을 강제한다."""

from fastapi import APIRouter, Depends

from app.api.routes import assets, aws, exports, me, overview, scans, scope, settings, targets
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

# WebSocket은 HTTPBearer dependency를 쓸 수 없어 별도 라우터. 핸들러 안에서 같은 authenticate_token으로 인증한다.
ws_router = APIRouter(prefix="/api/v1")
ws_router.include_router(scans.ws_router)
