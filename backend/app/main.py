from fastapi import FastAPI

from app import __version__
from app.api.router import api_router, public_router, ws_router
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
    app.include_router(public_router)
    app.include_router(api_router)
    app.include_router(ws_router)
    _document_ws_messages(app)
    return app


def _document_ws_messages(app: FastAPI) -> None:
    """WebSocket은 OpenAPI에 나오지 않으므로 메시지 스키마를 components에 추가해 프론트 타입 생성에 포함시킨다."""
    from pydantic.json_schema import models_json_schema

    from app.api.schemas import ScanProgressMessage

    original = app.openapi

    def openapi() -> dict:
        if app.openapi_schema is None:
            schema = original()
            _, defs = models_json_schema([(ScanProgressMessage, "serialization")], ref_template="#/components/schemas/{model}")
            schema["components"]["schemas"].update(defs["$defs"])
            app.openapi_schema = schema
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]


app = create_app()
