"""인증/인가의 단일 진입점.

모든 보호 엔드포인트는 `get_current_principal`을 거친다.
MVP는 ADMIN_TOKEN Bearer 인증이고, Phase 5에서 이 함수 내부만 OIDC 검증으로 교체한다.
호출부(라우터)는 `Principal`과 `require_roles`만 알면 되므로 교체 시 변경이 없다.
"""

import secrets
from dataclasses import dataclass, field
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings, get_settings

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    """인증된 주체. Phase 5에서 OIDC의 sub, 팀 정보 등이 채워진다."""

    subject: str
    roles: frozenset[str]
    auth_method: str
    teams: frozenset[str] = field(default_factory=frozenset)

    def has_any_role(self, *roles: str) -> bool:
        return "admin" in self.roles or bool(self.roles.intersection(roles))


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )


def authenticate_token(token: str | None, settings: Settings) -> Principal | None:
    """토큰 → Principal. HTTP와 WebSocket이 공유하는 유일한 검증 로직 (Phase 5: OIDC JWT 검증으로 교체)."""
    if not token:
        return None
    expected = settings.admin_token.get_secret_value().encode()
    if not secrets.compare_digest(token.encode(), expected):
        return None
    return Principal(subject="admin", roles=frozenset({"admin"}), auth_method="admin_token")


def get_current_principal(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    principal = authenticate_token(credentials.credentials, settings)
    if principal is None:
        raise _unauthorized()
    return principal


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]


def require_roles(*roles: str):
    """역할 기반 인가 dependency. MVP에서는 admin만 존재하므로 항상 통과한다."""

    def _checker(principal: CurrentPrincipal) -> Principal:
        if not principal.has_any_role(*roles):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        return principal

    return _checker
