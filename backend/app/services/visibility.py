"""팀 스코프 가시성 (Phase 5, D-052).

- admin(및 break-glass)은 전체를 본다 → 필터 없음(None).
- 그 외 사용자는 "자기 팀 allow 규칙 안에 있고, 어떤 deny 규칙(전역·다른 팀 포함)에도 걸리지 않는" 대상만 본다.
  · 호스트/IP: ip <<= 팀 allow  AND NOT ip <<= deny
  · 대상(Target, CIDR): value <<= 팀 allow  AND NOT value && deny (일부라도 겹치면 숨김)
- 팀이 없거나 팀에 allow 규칙이 없으면 아무것도 보이지 않는다.
- 범위 밖 객체는 403이 아니라 404로 응답한다 (존재 여부를 드러내지 않기 위해).

스캔 실행 시점의 범위 강제(app/core/scope.py, worker 이중 검사)는 전역 규칙 기준으로 그대로 유지된다.
이 모듈은 "누가 무엇을 보고 요청할 수 있는가"만 정한다.
"""

from sqlalchemy import ColumnElement, Select, and_, exists, false

from app.core.security import Principal
from app.models import ScopeRuleModel as SR


def _allow(principal: Principal, cond) -> ColumnElement[bool]:
    return exists().where(SR.type == "allow", SR.owner_team_id.in_(sorted(principal.team_ids)), cond)


def ip_clause(principal: Principal, col) -> ColumnElement[bool] | None:
    """INET 컬럼(Host.ip 등)에 대한 가시성 조건. None이면 제한 없음."""
    if principal.is_admin:
        return None
    if not principal.team_ids:
        return false()
    return and_(_allow(principal, col.op("<<=")(SR.cidr)), ~exists().where(SR.type == "deny", col.op("<<=")(SR.cidr)))


def target_clause(principal: Principal, col) -> ColumnElement[bool] | None:
    """CIDR 컬럼(Target.value)에 대한 가시성 조건. 대역 전체가 팀 allow 안에 있고 deny와 전혀 겹치지 않아야 한다."""
    if principal.is_admin:
        return None
    if not principal.team_ids:
        return false()
    return and_(_allow(principal, col.op("<<=")(SR.cidr)), ~exists().where(SR.type == "deny", col.op("&&")(SR.cidr)))


def restrict(q: Select, clause: ColumnElement[bool] | None) -> Select:
    return q if clause is None else q.where(clause)
