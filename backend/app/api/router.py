"""보호 API 라우터. 여기에 붙는 모든 라우트는 라우터 레벨에서 인증을 강제한다."""

from fastapi import APIRouter, Depends

from app.api.routes import me
from app.core.security import get_current_principal

api_router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_current_principal)])
api_router.include_router(me.router)
# Phase 1: scope, targets, scans, hosts, findings 라우터를 여기에 추가
