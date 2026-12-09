import ipaddress

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import select

from app.api.deps import DB, ClientIP
from app.api.schemas import ScopeRuleIn, ScopeRuleOut
from app.core.scope import TargetValidationError, parse_target
from app.core.security import Admin, Viewer
from app.models import ScopeRuleModel, Team
from app.services.audit import audit

router = APIRouter(prefix="/scope", tags=["scope"])

# allow 규칙이 이보다 넓으면 allowlist의 의미가 없어진다 (예: 0.0.0.0/0)
MIN_ALLOW_PREFIX = {4: 8, 6: 16}


@router.get("", response_model=list[ScopeRuleOut])
def list_scope(db: DB, principal: Viewer) -> list[ScopeRuleModel]:
    """admin은 전체, 그 외 사용자는 자기 팀 소유 규칙만 본다 (D-052)."""
    q = select(ScopeRuleModel).order_by(ScopeRuleModel.type.desc(), ScopeRuleModel.cidr)
    if not principal.is_admin:
        q = q.where(ScopeRuleModel.owner_team_id.in_(sorted(principal.team_ids)))
    return list(db.scalars(q))


@router.post("", response_model=ScopeRuleOut, status_code=status.HTTP_201_CREATED,
             responses={409: {"description": "duplicate"}, 422: {"description": "invalid cidr"}})  # fmt: skip
def create_scope(body: ScopeRuleIn, db: DB, principal: Admin, ip: ClientIP) -> ScopeRuleModel:
    try:
        net = parse_target(body.cidr)
    except TargetValidationError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, e.as_detail()) from e
    if body.type == "allow" and net.prefixlen < MIN_ALLOW_PREFIX[net.version]:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            {"code": "scope_too_broad",
             "message": f"allow 규칙은 IPv{net.version} /{MIN_ALLOW_PREFIX[net.version]} 이상으로 좁혀야 합니다."},
        )  # fmt: skip
    if body.owner_team_id is not None and db.get(Team, body.owner_team_id) is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, {"code": "team_not_found", "message": "존재하지 않는 팀입니다."})
    same_owner = ScopeRuleModel.owner_team_id.is_not_distinct_from(body.owner_team_id)
    exists = db.scalar(select(ScopeRuleModel.id).where(ScopeRuleModel.cidr == str(net), ScopeRuleModel.type == body.type, same_owner))
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, {"code": "duplicate", "message": f"이미 존재하는 규칙입니다 (id={exists})."})

    rule = ScopeRuleModel(cidr=str(net), type=body.type, description=body.description, owner_team_id=body.owner_team_id,
                          created_by=principal.subject)  # fmt: skip
    db.add(rule)
    db.flush()
    audit(db, actor=principal.subject, action="scope.create", object_type="scope_rule", object_id=rule.id,
          detail={"cidr": str(net), "type": body.type, "owner_team_id": body.owner_team_id}, client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scope(rule_id: int, db: DB, principal: Admin, ip: ClientIP) -> Response:
    rule = db.get(ScopeRuleModel, rule_id)
    if rule is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": "scope rule not found"})
    detail = {"cidr": str(ipaddress.ip_network(str(rule.cidr))), "type": rule.type, "owner_team_id": rule.owner_team_id}
    db.delete(rule)
    audit(db, actor=principal.subject, action="scope.delete", object_type="scope_rule", object_id=rule_id,
          detail=detail, client_ip=ip)  # fmt: skip
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
