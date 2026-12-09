"""인증/인가의 단일 진입점 (Phase 5, D-049~D-051).

- 인증: OIDC 액세스 토큰(JWT)을 IdP의 JWKS로 검증한다. ADMIN_TOKEN은 break-glass(비상 접근) 전용이다.
- 인가: 역할은 앱 DB(users.role)가 정한다. 첫 로그인 사용자는 role=NULL(권한 없음)로 생성된다.
- 모든 보호 라우트는 라우터 레벨의 `get_current_principal`을 거치고,
  엔드포인트마다 `require_role(...)`(또는 `/me`만 `require_authenticated()`)을 선언한다.
  선언이 빠진 라우트는 tests/test_permissions.py가 실패시킨다.
"""

import json
import logging
import secrets
import threading
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import jwt
from fastapi import Depends, HTTPException, Request, params, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models import AuditLog, User, team_members
from app.models.user import ROLE_RANK
from app.services.audit import audit

log = logging.getLogger(__name__)
_bearer = HTTPBearer(auto_error=False)

BREAK_GLASS_ACTOR = "break-glass"
BREAK_GLASS_AUDIT_INTERVAL = timedelta(minutes=15)
LAST_LOGIN_INTERVAL = timedelta(minutes=5)
JWKS_TIMEOUT_S = 5


@dataclass(frozen=True)
class Principal:
    """인증된 주체.

    subject는 감사 로그의 actor로 쓰인다 (OIDC: 이메일 → username → sub 순, break-glass: "break-glass").
    team_ids는 팀 스코프 필터(app/services/visibility.py)에 쓰인다. admin은 팀과 무관하게 전체를 본다.
    """

    subject: str
    role: str | None
    auth_method: str  # "oidc" | "break_glass"
    user_id: int | None = None
    email: str | None = None
    name: str | None = None
    active: bool = True
    team_ids: frozenset[int] = field(default_factory=frozenset)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def roles(self) -> frozenset[str]:
        return frozenset({self.role}) if self.role else frozenset()

    def has_role(self, min_role: str) -> bool:
        return self.role is not None and ROLE_RANK[self.role] >= ROLE_RANK[min_role]


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )


# ── OIDC 토큰 검증 ────────────────────────────────────────


class TokenError(Exception):
    pass


class OidcVerifier:
    """JWKS 기반 JWT 검증기. 서명 키는 캐시하고, 모르는 kid가 오면 한 번 다시 받는다 (키 롤오버)."""

    def __init__(self, settings: Settings):
        assert settings.oidc_issuer and settings.oidc_audience
        self.issuer = settings.oidc_issuer
        self.audience = settings.oidc_audience
        self.audience_claim = settings.oidc_audience_claim
        self.algorithms = settings.oidc_algorithm_list
        self.leeway = settings.oidc_leeway_s
        self._jwks_url = settings.oidc_jwks_url
        self._client: jwt.PyJWKClient | None = None
        self._lock = threading.Lock()

    def _jwks_client(self) -> jwt.PyJWKClient:
        with self._lock:
            if self._client is None:
                url = self._jwks_url or self._discover_jwks_url()
                self._client = jwt.PyJWKClient(url, cache_keys=True, lifespan=600, timeout=JWKS_TIMEOUT_S)
            return self._client

    def _discover_jwks_url(self) -> str:
        url = self.issuer.rstrip("/") + "/.well-known/openid-configuration"
        if not url.startswith(("https://", "http://")):
            raise TokenError("invalid issuer url")
        with urllib.request.urlopen(url, timeout=JWKS_TIMEOUT_S) as resp:  # noqa: S310 (스킴 검사함)
            return json.load(resp)["jwks_uri"]

    def verify(self, token: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise TokenError("malformed token") from e
        if header.get("alg") not in self.algorithms:  # none, HS256 등은 키를 찾기 전에 거부
            raise TokenError("algorithm not allowed")
        try:
            key = self._jwks_client().get_signing_key_from_jwt(token)
        except (jwt.PyJWKClientError, jwt.PyJWTError, OSError) as e:
            raise TokenError("signing key not found") from e
        check_aud = self.audience_claim == "aud"
        try:
            claims = jwt.decode(
                token,
                key.key,
                algorithms=self.algorithms,
                issuer=self.issuer,
                audience=self.audience if check_aud else None,
                leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": check_aud},
            )
        except jwt.PyJWTError as e:
            raise TokenError(str(e)) from e
        if not check_aud:
            # Cognito 액세스 토큰: aud 대신 client_id, token_use=access
            if claims.get("client_id") != self.audience:
                raise TokenError("invalid client_id")
            if claims.get("token_use", "access") != "access":
                raise TokenError("not an access token")
        return claims


_verifier_lock = threading.Lock()
_verifiers: dict[tuple, OidcVerifier] = {}


def get_verifier(settings: Settings) -> OidcVerifier:
    key = (settings.oidc_issuer, settings.oidc_jwks_url, settings.oidc_audience, settings.oidc_audience_claim,
           settings.oidc_algorithms, settings.oidc_leeway_s)  # fmt: skip
    with _verifier_lock:
        if key not in _verifiers:
            _verifiers[key] = OidcVerifier(settings)
        return _verifiers[key]


# ── 사용자 프로비저닝 ─────────────────────────────────────


def _str_claim(claims: dict[str, Any], name: str, limit: int) -> str | None:
    v = claims.get(name)
    return v[:limit] if isinstance(v, str) and v else None


def _provision_user(db: Session, claims: dict[str, Any], settings: Settings, ip: str | None) -> User:
    """(issuer, sub)로 사용자를 찾거나 만든다. 프로필은 토큰 값으로 갱신하고, last_login_at은 5분에 한 번만 쓴다."""
    iss, sub = claims["iss"], str(claims["sub"])
    email = _str_claim(claims, "email", 320)
    profile = {
        "email": email.lower() if email else None,
        "name": _str_claim(claims, "name", 200),
        "username": _str_claim(claims, "preferred_username", 200) or _str_claim(claims, "username", 200),
    }
    now = datetime.now(UTC)
    user = db.scalar(select(User).where(User.issuer == iss, User.sub == sub))
    if user is None:
        verified = claims.get("email_verified") in (True, "true")
        bootstrap = bool(profile["email"] and verified and profile["email"] in settings.oidc_initial_admin_emails)
        user = User(issuer=iss, sub=sub, role="admin" if bootstrap else None, active=True, last_login_at=now, **profile)
        db.add(user)
        try:
            db.flush()
        except IntegrityError:  # 같은 사용자의 첫 요청이 동시에 들어온 경우
            db.rollback()
            user = db.scalar(select(User).where(User.issuer == iss, User.sub == sub))
            assert user is not None
            return user
        audit(db, actor=profile["email"] or profile["username"] or sub, action="user.created", object_type="user",
              object_id=user.id, detail={"role": user.role, "bootstrap_admin": bootstrap}, client_ip=ip)  # fmt: skip
        db.commit()
        return user
    changed = False
    for k, v in profile.items():
        if v is not None and getattr(user, k) != v:
            setattr(user, k, v)
            changed = True
    if user.last_login_at is None or now - user.last_login_at > LAST_LOGIN_INTERVAL:
        user.last_login_at = now
        changed = True
    if changed:
        db.commit()
    return user


def principal_for_user(db: Session, user: User, auth_method: str = "oidc") -> Principal:
    team_ids = frozenset(db.scalars(select(team_members.c.team_id).where(team_members.c.user_id == user.id)))
    return Principal(
        subject=user.email or user.username or user.sub,
        role=user.role,
        auth_method=auth_method,
        user_id=user.id,
        email=user.email,
        name=user.name,
        active=user.active,
        team_ids=team_ids,
    )


# ── break-glass ───────────────────────────────────────────


def _break_glass(db: Session, ip: str | None) -> Principal:
    """ADMIN_TOKEN 사용. 같은 IP에서는 15분에 한 번만 감사 로그를 남긴다 (매 요청 기록은 로그를 덮어 버린다)."""
    since = datetime.now(UTC) - BREAK_GLASS_AUDIT_INTERVAL
    q = select(AuditLog.id).where(AuditLog.action == "auth.break_glass", AuditLog.created_at >= since)
    q = q.where(AuditLog.client_ip == ip) if ip else q.where(AuditLog.client_ip.is_(None))
    if db.scalar(q.limit(1)) is None:
        audit(db, actor=BREAK_GLASS_ACTOR, action="auth.break_glass", object_type="auth", client_ip=ip)
        db.commit()
        log.warning("break-glass ADMIN_TOKEN used (client_ip=%s)", ip)
    return Principal(subject=BREAK_GLASS_ACTOR, role="admin", auth_method="break_glass")


def _is_break_glass_token(token: str, settings: Settings) -> bool:
    if not settings.break_glass_enabled or settings.admin_token is None:
        return False
    return secrets.compare_digest(token.encode(), settings.admin_token.get_secret_value().encode())


def authenticate_token(token: str | None, settings: Settings, db: Session, client_ip: str | None = None) -> Principal | None:
    """토큰 → Principal. HTTP와 WebSocket이 공유하는 유일한 검증 로직. 실패하면 None."""
    if not token:
        return None
    if _is_break_glass_token(token, settings):
        return _break_glass(db, client_ip)
    if not settings.oidc_enabled:
        return None
    try:
        claims = get_verifier(settings).verify(token)
    except TokenError as e:
        log.info("oidc token rejected: %s", e)
        return None
    user = _provision_user(db, claims, settings, client_ip)
    return principal_for_user(db, user)


def _client_ip(request: Request) -> str | None:
    from app.api.deps import client_ip  # 순환 import 방지

    return client_ip(request)


def get_current_principal(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    settings: Annotated[Settings, Depends(get_settings)],
    db: Annotated[Session, Depends(get_db)],
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    principal = authenticate_token(credentials.credentials, settings, db, _client_ip(request))
    if principal is None:
        raise _unauthorized()
    if not principal.active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, {"code": "account_disabled", "message": "account is disabled"})
    return principal


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]


# ── 인가 ──────────────────────────────────────────────────

ROLE_MARKER = "_asm_required_role"
AUTHENTICATED = "authenticated"  # 역할 없이 로그인만 필요 (/me)


def _role_checker(min_role: str):
    def checker(principal: CurrentPrincipal) -> Principal:
        if min_role != AUTHENTICATED and not principal.has_role(min_role):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                {"code": "forbidden", "message": f"requires role {min_role}", "required_role": min_role},
            )
        return principal

    setattr(checker, ROLE_MARKER, min_role)
    checker.__name__ = f"require_{min_role}"
    return checker


_checkers = {r: _role_checker(r) for r in (*ROLE_RANK, AUTHENTICATED)}


def require_role(min_role: str) -> params.Depends:
    """엔드포인트 권한 선언. `@router.get(..., dependencies=[require_role("operator")])`.

    역할은 viewer < operator < admin 순서로 상위가 하위 권한을 포함한다.
    """
    if min_role not in ROLE_RANK:
        raise ValueError(f"unknown role: {min_role}")
    return Depends(_checkers[min_role])


def require_authenticated() -> params.Depends:
    """역할이 없어도 되는 라우트(/me)용 명시적 선언."""
    return Depends(_checkers[AUTHENTICATED])


def required_role_of(call: Any) -> str | None:
    return getattr(call, ROLE_MARKER, None)


def role_annotation(min_role: str):
    """핸들러 인자로 Principal을 받으면서 동시에 권한을 선언할 때: `principal: Operator`."""
    return Annotated[Principal, require_role(min_role)]


Viewer = role_annotation("viewer")
Operator = role_annotation("operator")
Admin = role_annotation("admin")
