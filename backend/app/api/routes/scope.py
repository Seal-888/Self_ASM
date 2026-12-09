import ipaddress

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import select

from app.api.deps import DB, ClientIP
from app.api.schemas import ScopeRuleIn, ScopeRuleOut
from app.core.scope import TargetValidationError, parse_target
from app.core.security import CurrentPrincipal
from app.models import ScopeRuleModel
from app.services.audit import audit

router = APIRouter(prefix="/scope", tags=["scope"])

# allow 규칙이 이보다 넓으면 allowlist의 의미가 없어진다 (예: 0.0.0.0/0)
MIN_ALLOW_PREFIX = {4: 8, 6: 16}


@router.get("", response_model=list[ScopeRuleOut])
def list_scope(db: DB) -> list[ScopeRuleModel]:
    return list(db.scalars(select(ScopeRuleModel).order_by(ScopeRuleModel.type.desc(), ScopeRuleModel.cidr)))


@router.post("", response_model=ScopeRuleOut, status_code=status.HTTP_201_CREATED,
             responses={409: {"description": "duplicate"}, 422: {"description": "invalid cidr"}})  # fmt: skip
def create_scope(body: ScopeRuleIn, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> ScopeRuleModel:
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
    exists = db.scalar(select(ScopeRuleModel.id).where(ScopeRuleModel.cidr == str(net), ScopeRuleModel.type == body.type))
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, {"code": "duplicate", "message": f"이미 존재하는 규칙입니다 (id={exists})."})

    rule = ScopeRuleModel(cidr=str(net), type=body.type, description=body.description, created_by=principal.subject)
    db.add(rule)
    db.flush()
    audit(db, actor=principal.subject, action="scope.create", object_type="scope_rule", object_id=rule.id,
          detail={"cidr": str(net), "type": body.type}, client_ip=ip)  # fmt: skip
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scope(rule_id: int, db: DB, principal: CurrentPrincipal, ip: ClientIP) -> Response:
    rule = db.get(ScopeRuleModel, rule_id)
    if rule is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, {"code": "not_found", "message": "scope rule not found"})
    detail = {"cidr": str(ipaddress.ip_network(str(rule.cidr))), "type": rule.type}
    db.delete(rule)
    audit(db, actor=principal.subject, action="scope.delete", object_type="scope_rule", object_id=rule_id,
          detail=detail, client_ip=ip)  # fmt: skip
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
