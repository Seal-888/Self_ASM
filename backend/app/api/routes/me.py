from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import select

from app.api.deps import DB
from app.core.security import CurrentPrincipal, require_authenticated
from app.models import Team

router = APIRouter(tags=["auth"])


class TeamRef(BaseModel):
    id: int
    name: str


class PrincipalOut(BaseModel):
    subject: str
    role: str | None
    roles: list[str]
    auth_method: str
    user_id: int | None = None
    email: str | None = None
    name: str | None = None
    teams: list[TeamRef] = []


@router.get("/me", response_model=PrincipalOut, dependencies=[require_authenticated()])
def me(principal: CurrentPrincipal, db: DB) -> PrincipalOut:
    """현재 인증된 주체. 역할이 없는 사용자(첫 로그인 직후)도 호출할 수 있다 — UI가 "권한 없음"을 보여 주는 데 쓴다."""
    teams = []
    if principal.team_ids:
        teams = [
            TeamRef(id=t.id, name=t.name)
            for t in db.scalars(select(Team).where(Team.id.in_(sorted(principal.team_ids))).order_by(Team.name))
        ]
    return PrincipalOut(
        subject=principal.subject,
        role=principal.role,
        roles=sorted(principal.roles),
        auth_method=principal.auth_method,
        user_id=principal.user_id,
        email=principal.email,
        name=principal.name,
        teams=teams,
    )
