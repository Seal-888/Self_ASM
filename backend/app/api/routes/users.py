"""사용자·팀 관리 (admin 전용, D-051).

인증은 IdP가 하고 역할·팀 소속은 여기서 정한다. 자기 자신의 역할을 낮추거나 비활성화할 수는 없다
(마지막 admin이 스스로 잠기는 사고 방지).
"""

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from app.api.deps import DB, ClientIP
from app.api.schemas import Page, Role, TeamIn, TeamOut, TeamPatch, UserOut, UserPatch
from app.core.security import Admin, require_role
from app.models import ScopeRuleModel, Team, User
from app.services.audit import audit

router = APIRouter(tags=["users"], dependencies=[require_role("admin")])


def _err(code: int, key: str, message: str) -> HTTPException:
    return HTTPException(code, {"code": key, "message": message})


def _label(u: User) -> str:
    return u.email or u.username or u.sub


# ── users ──
@router.get("/users", response_model=Page[UserOut])
def list_users(
    db: DB,
    principal: Admin,
    q: str | None = Query(None, max_length=200, description="이메일·이름·username 부분 일치"),
    role: Role | None = None,
    no_role: bool = Query(False, description="역할이 없는(승인 대기) 사용자만"),
    team_id: int | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    stmt = select(User)
    if q:
        like = f"%{q.replace('%', r'\%').replace('_', r'\_')}%"
        stmt = stmt.where(
            or_(User.email.ilike(like, escape="\\"), User.name.ilike(like, escape="\\"), User.username.ilike(like, escape="\\"))
        )
    if role:
        stmt = stmt.where(User.role == role)
    if no_role:
        stmt = stmt.where(User.role.is_(None))
    if team_id is not None:
        stmt = stmt.where(User.teams.any(Team.id == team_id))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.options(selectinload(User.teams)).order_by(User.id).limit(limit).offset(offset)).all()
    return {"items": rows, "total": total, "limit": limit, "offset": offset}


@router.get("/users/{user_id}", response_model=UserOut)
def get_user(user_id: int, db: DB, principal: Admin) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise _err(404, "not_found", "user not found")
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: int, body: UserPatch, db: DB, principal: Admin, ip: ClientIP) -> User:
    user = db.get(User, user_id, with_for_update=True)
    if user is None:
        raise _err(404, "not_found", "user not found")
    fields = body.model_fields_set
    is_self = principal.user_id == user.id
    if is_self and "role" in fields and body.role != "admin":
        raise _err(409, "self_demotion", "자기 자신의 admin 역할은 낮출 수 없습니다.")
    if is_self and body.active is False:
        raise _err(409, "self_deactivation", "자기 자신을 비활성화할 수 없습니다.")
    before = {"role": user.role, "active": user.active, "team_ids": sorted(t.id for t in user.teams)}
    if "role" in fields:
        user.role = body.role
    if "active" in fields and body.active is not None:
        user.active = body.active
    if "team_ids" in fields and body.team_ids is not None:
        ids = sorted(set(body.team_ids))
        teams = list(db.scalars(select(Team).where(Team.id.in_(ids))))
        if len(teams) != len(ids):
            raise _err(422, "team_not_found", "존재하지 않는 팀이 포함되어 있습니다.")
        user.teams = teams
    after = {"role": user.role, "active": user.active, "team_ids": sorted(t.id for t in user.teams)}
    changed = {k: {"from": before[k], "to": after[k]} for k in before if before[k] != after[k]}
    if changed:
        audit(db, actor=principal.subject, action="user.update", object_type="user", object_id=user.id,
              detail={"user": _label(user), **changed}, client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(user)
    return user


# ── teams ──
def _team_out(db, team: Team) -> TeamOut:
    rules = db.scalar(select(func.count(ScopeRuleModel.id)).where(ScopeRuleModel.owner_team_id == team.id)) or 0
    return TeamOut(id=team.id, name=team.name, description=team.description, created_at=team.created_at,
                   members=[{"id": u.id, "name": _label(u)} for u in team.members], rule_count=rules)  # fmt: skip


def _get_team(db, team_id: int) -> Team:
    team = db.get(Team, team_id)
    if team is None:
        raise _err(404, "not_found", "team not found")
    return team


@router.get("/teams", response_model=list[TeamOut])
def list_teams(db: DB, principal: Admin) -> list[TeamOut]:
    teams = db.scalars(select(Team).options(selectinload(Team.members)).order_by(Team.name)).all()
    return [_team_out(db, t) for t in teams]


@router.post("/teams", response_model=TeamOut, status_code=status.HTTP_201_CREATED)
def create_team(body: TeamIn, db: DB, principal: Admin, ip: ClientIP) -> TeamOut:
    team = Team(name=body.name.strip(), description=body.description)
    db.add(team)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise _err(409, "duplicate", f"이미 있는 팀 이름입니다: {body.name}") from e
    audit(
        db, actor=principal.subject, action="team.create", object_type="team", object_id=team.id, detail={"name": team.name}, client_ip=ip
    )
    db.commit()
    return _team_out(db, team)


@router.patch("/teams/{team_id}", response_model=TeamOut)
def update_team(team_id: int, body: TeamPatch, db: DB, principal: Admin, ip: ClientIP) -> TeamOut:
    team = _get_team(db, team_id)
    before = {"name": team.name, "description": team.description}
    if body.name is not None:
        team.name = body.name.strip()
    if "description" in body.model_fields_set:
        team.description = body.description
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise _err(409, "duplicate", f"이미 있는 팀 이름입니다: {body.name}") from e
    audit(db, actor=principal.subject, action="team.update", object_type="team", object_id=team.id,
          detail={"from": before, "to": {"name": team.name, "description": team.description}}, client_ip=ip)  # fmt: skip
    db.commit()
    return _team_out(db, team)


@router.delete("/teams/{team_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_team(team_id: int, db: DB, principal: Admin, ip: ClientIP) -> Response:
    team = _get_team(db, team_id)
    rules = db.scalar(select(func.count(ScopeRuleModel.id)).where(ScopeRuleModel.owner_team_id == team_id)) or 0
    if rules:
        raise _err(409, "team_has_rules", f"이 팀이 소유한 스코프 규칙 {rules}개를 먼저 삭제하거나 옮기세요.")
    name, members = team.name, len(team.members)
    db.delete(team)
    audit(db, actor=principal.subject, action="team.delete", object_type="team", object_id=team_id,
          detail={"name": name, "members": members}, client_ip=ip)  # fmt: skip
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
