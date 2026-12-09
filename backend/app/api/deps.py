import ipaddress
from typing import Annotated

from fastapi import Depends, Request
from redis import Redis
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.worker import progress

DB = Annotated[Session, Depends(get_db)]
AppSettings = Annotated[Settings, Depends(get_settings)]


def get_redis() -> Redis:
    return progress.get_redis()


RedisDep = Annotated[Redis, Depends(get_redis)]


def client_ip(request: Request) -> str | None:
    """감사 로그용 요청자 IP. IP가 아닌 값(유닉스 소켓, 테스트 클라이언트 등)은 None.

    nginx 뒤에서는 uvicorn --proxy-headers가 X-Forwarded-For를 반영한다.
    """
    return normalize_ip(request.client.host if request.client else None)


def normalize_ip(host: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(host)) if host else None
    except ValueError:
        return None


ClientIP = Annotated[str | None, Depends(client_ip)]
