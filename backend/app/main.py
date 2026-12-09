from fastapi import FastAPI

from app import __version__
from app.api.router import api_router, ws_router
from app.api.routes import health
from app.core.config import get_settings


def create_app() -> FastAPI:
    settings = get_settings()  # 설정 오류(예: 약한 ADMIN_TOKEN)는 기동 시점에 실패시킨다
    is_dev = settings.asm_env == "dev"
    app = FastAPI(
        title="AWS Attack Surface Management",
        version=__version__,
        docs_url="/api/docs" if is_dev else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if is_dev else None,
    )
    app.include_router(health.router)
    app.include_router(api_router)
    app.include_router(ws_router)
    return app


app = create_app()
