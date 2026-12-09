from fastapi import APIRouter
from pydantic import BaseModel

from app.core.security import CurrentPrincipal

router = APIRouter(tags=["auth"])


class PrincipalOut(BaseModel):
    subject: str
    roles: list[str]
    auth_method: str


@router.get("/me", response_model=PrincipalOut)
def me(principal: CurrentPrincipal) -> PrincipalOut:
    """현재 인증된 주체. 프론트엔드 로그인 확인용."""
    return PrincipalOut(
        subject=principal.subject,
        roles=sorted(principal.roles),
        auth_method=principal.auth_method,
    )
