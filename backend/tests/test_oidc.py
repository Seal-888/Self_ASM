"""OIDC 액세스 토큰 검증·사용자 프로비저닝·break-glass (D-049, D-050)."""

import time

import jwt
import pytest
from sqlalchemy import select

from tests.conftest import OIDC_ISSUER, make_token


def _me(client, token):
    return client.get("/api/v1/me", headers={"Authorization": f"Bearer {token}"})


def test_valid_token_provisions_user_without_role(client, db, oidc):
    from app.models import AuditLog, User

    r = _me(client, oidc.token(sub="abc", email="New@Example.com", name="New User"))
    assert r.status_code == 200
    body = r.json()
    assert (body["subject"], body["role"], body["auth_method"], body["teams"]) == ("new@example.com", None, "oidc", [])
    user = db.scalars(select(User)).one()
    assert (user.issuer, user.sub, user.email, user.name, user.role, user.active) == (
        OIDC_ISSUER,
        "abc",
        "new@example.com",
        "New User",
        None,
        True,
    )
    assert db.scalar(select(AuditLog.action).where(AuditLog.object_type == "user")) == "user.created"
    # 역할이 없으면 /me 외에는 403
    assert client.get("/api/v1/hosts", headers={"Authorization": f"Bearer {oidc.token(sub='abc')}"}).status_code == 403


def test_second_login_updates_profile_and_reuses_row(client, db, oidc):
    from app.models import User

    assert _me(client, oidc.token(sub="s1", email="a@example.com")).status_code == 200
    assert _me(client, oidc.token(sub="s1", email="b@example.com")).status_code == 200
    users = db.scalars(select(User)).all()
    assert len(users) == 1 and users[0].email == "b@example.com"


def test_initial_admin_requires_verified_email(client, db, oidc, monkeypatch):
    from app.core.config import get_settings
    from app.models import User

    monkeypatch.setenv("OIDC_INITIAL_ADMINS", "boss@example.com, other@example.com")
    get_settings.cache_clear()
    assert _me(client, oidc.token(sub="u1", email="boss@example.com", email_verified=False)).json()["role"] is None
    assert _me(client, oidc.token(sub="u2", email="Boss@example.com", email_verified=True)).json()["role"] == "admin"
    # 이미 있는 사용자는 승격하지 않는다 (첫 로그인 시에만)
    assert _me(client, oidc.token(sub="u1", email="boss@example.com", email_verified=True)).json()["role"] is None
    assert db.scalar(select(User.role).where(User.sub == "u2")) == "admin"


def _forged(rsa_keys, **kw):
    return make_token(rsa_keys["kid-1"], **kw)


@pytest.mark.parametrize(
    "case",
    ["wrong_issuer", "wrong_audience", "expired", "not_yet_valid", "no_sub", "no_exp", "unknown_key", "wrong_signature",
     "alg_none", "alg_hs256_with_public_key", "garbage"],
)  # fmt: skip
def test_invalid_tokens_are_rejected(client, db, oidc, rsa_keys, case):
    from app.models import User

    now = int(time.time())
    if case == "wrong_issuer":
        token = _forged(rsa_keys, iss="https://evil.test/realms/asm")
    elif case == "wrong_audience":
        token = _forged(rsa_keys, aud="account")
    elif case == "expired":
        token = _forged(rsa_keys, iat=now - 3600, exp=now - 120)  # leeway(30초)보다 오래 지남
    elif case == "not_yet_valid":
        token = _forged(rsa_keys, nbf=now + 600)
    elif case == "no_sub":
        token = _forged(rsa_keys, sub=None)
    elif case == "no_exp":
        token = jwt.encode({"iss": OIDC_ISSUER, "aud": "asm-api", "sub": "x", "iat": now}, rsa_keys["kid-1"], "RS256",
                           headers={"kid": "kid-1"})  # fmt: skip
    elif case == "unknown_key":
        token = make_token(rsa_keys["other"], kid="kid-2")
    elif case == "wrong_signature":
        token = make_token(rsa_keys["other"], kid="kid-1")  # 아는 kid, 다른 키로 서명
    elif case == "alg_none":
        token = jwt.encode({"iss": OIDC_ISSUER, "aud": "asm-api", "sub": "x", "iat": now, "exp": now + 300}, None, "none")
    elif case == "alg_hs256_with_public_key":
        # 공개키를 HMAC 비밀로 쓰는 고전적 혼동 공격
        from cryptography.hazmat.primitives import serialization

        pem = rsa_keys["kid-1"].public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        import base64
        import hashlib
        import hmac
        import json

        def b64(b: bytes) -> str:
            return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

        head = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "kid-1"}).encode())
        body = b64(json.dumps({"iss": OIDC_ISSUER, "aud": "asm-api", "sub": "x", "iat": now, "exp": now + 300}).encode())
        sig = b64(hmac.new(pem, f"{head}.{body}".encode(), hashlib.sha256).digest())
        token = f"{head}.{body}.{sig}"
    else:
        token = "not.a.jwt"
    r = _me(client, token)
    assert r.status_code == 401
    assert db.scalars(select(User)).all() == []


def test_key_rotation_refetches_jwks_once(client, db, oidc, rsa_keys):
    from tests.conftest import JWKS_FETCHES, publish_jwks

    assert _me(client, oidc.token()).status_code == 200
    fetched = len(JWKS_FETCHES)
    assert _me(client, oidc.token()).status_code == 200
    assert len(JWKS_FETCHES) == fetched  # 캐시 사용
    publish_jwks({"kid-1": rsa_keys["kid-1"], "kid-2": rsa_keys["other"]})  # IdP가 새 키를 추가
    assert _me(client, make_token(rsa_keys["other"], kid="kid-2")).status_code == 200
    assert len(JWKS_FETCHES) == fetched + 1
    assert JWKS_FETCHES[-1] == "http://idp.internal/realms/asm/certs"  # 내부 JWKS 주소 사용


def test_cognito_style_client_id_audience(client, db, oidc, rsa_keys, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setenv("OIDC_AUDIENCE_CLAIM", "client_id")
    monkeypatch.setenv("OIDC_AUDIENCE", "cognito-app-client")
    get_settings.cache_clear()
    ok = _forged(rsa_keys, aud=None, client_id="cognito-app-client", token_use="access")
    assert _me(client, ok).status_code == 200
    assert _me(client, _forged(rsa_keys, aud=None, client_id="other-client", token_use="access")).status_code == 401
    assert _me(client, _forged(rsa_keys, aud=None, client_id="cognito-app-client", token_use="id")).status_code == 401


def test_break_glass_audit_is_throttled_per_ip(client, db, auth_headers):
    from app.models import AuditLog

    for _ in range(3):
        assert client.get("/api/v1/me", headers=auth_headers).status_code == 200
    rows = db.scalars(select(AuditLog).where(AuditLog.action == "auth.break_glass")).all()
    assert len(rows) == 1 and rows[0].actor == "break-glass"


def test_break_glass_can_be_disabled(client, db, auth_headers, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setenv("BREAK_GLASS_ENABLED", "false")
    get_settings.cache_clear()
    assert client.get("/api/v1/me", headers=auth_headers).status_code == 401
    assert client.get("/api/v1/auth/config").json()["break_glass_enabled"] is False


def test_settings_require_some_auth_method(monkeypatch):
    from pydantic import ValidationError

    from app.core.config import Settings

    for k in ("OIDC_ISSUER", "OIDC_AUDIENCE"):
        monkeypatch.delenv(k)
    monkeypatch.setenv("BREAK_GLASS_ENABLED", "false")
    with pytest.raises(ValidationError, match="no authentication method"):
        Settings()
    monkeypatch.setenv("OIDC_ISSUER", OIDC_ISSUER)
    with pytest.raises(ValidationError, match="OIDC_AUDIENCE is required"):
        Settings()
    monkeypatch.setenv("OIDC_ALGORITHMS", "RS256,HS256")
    monkeypatch.setenv("OIDC_AUDIENCE", "x")
    with pytest.raises(ValidationError, match="OIDC_ALGORITHMS"):
        Settings()
