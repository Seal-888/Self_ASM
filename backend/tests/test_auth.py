import pytest
from pydantic import ValidationError


def test_api_requires_token(client):
    r = client.get("/api/v1/me")
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


def test_api_rejects_wrong_token(client):
    r = client.get("/api/v1/me", headers={"Authorization": "Bearer wrong-token"})
    assert r.status_code == 401


def test_api_rejects_non_bearer_scheme(client):
    from tests.conftest import TEST_TOKEN

    r = client.get("/api/v1/me", headers={"Authorization": f"Basic {TEST_TOKEN}"})
    assert r.status_code == 401


def test_break_glass_token_is_admin(client, auth_headers, db):
    r = client.get("/api/v1/me", headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert (body["subject"], body["role"], body["roles"], body["auth_method"]) == ("break-glass", "admin", ["admin"], "break_glass")


PUBLIC_PATHS = {"/healthz", "/readyz", "/api/v1/auth/config"}


def unprotected_routes(client) -> tuple[list[str], int]:
    """OpenAPI에 노출된 모든 HTTP 경로(공개 헬스체크 제외)를 토큰 없이 호출해서 401이 아닌 것을 돌려준다.

    FastAPI 0.16x부터 app.routes가 include된 라우터를 펼치지 않으므로, 공개 API인 OpenAPI 스키마로 열거한다.
    """
    import re

    bad, checked = [], 0
    for path, ops in client.app.openapi()["paths"].items():
        if path in PUBLIC_PATHS:
            continue
        concrete = re.sub(r"\{[^}]+\}", "1", path)
        for method in ops:
            checked += 1
            if client.request(method.upper(), concrete).status_code != 401:
                bad.append(f"{method.upper()} {path}")
    return bad, checked


def test_every_api_route_is_protected(client):
    bad, checked = unprotected_routes(client)
    assert bad == []
    assert checked >= 15, f"only {checked} routes checked; route enumeration is broken"


def test_public_paths_are_only_health(client):
    paths = set(client.app.openapi()["paths"])
    assert {p for p in paths if not p.startswith("/api/v1/")} | {"/api/v1/auth/config"} == PUBLIC_PATHS


def test_auth_config_is_public_and_has_no_secrets(client):
    r = client.get("/api/v1/auth/config")
    assert r.status_code == 200
    assert r.json() == {"oidc_enabled": True, "issuer": "https://idp.test/realms/asm", "client_id": "asm-web",
                        "scope": "openid profile email", "break_glass_enabled": True}  # fmt: skip


@pytest.mark.parametrize("token", ["short", "change-me-to-a-long-random-string-at-least-32-chars"])
def test_weak_or_placeholder_token_rejected(monkeypatch, token):
    from app.core.config import Settings

    monkeypatch.setenv("ADMIN_TOKEN", token)
    with pytest.raises(ValidationError):
        Settings()


def test_docs_disabled_in_prod(monkeypatch):
    from fastapi.testclient import TestClient

    from app.core.config import get_settings
    from app.main import create_app

    monkeypatch.setenv("ASM_ENV", "prod")
    get_settings.cache_clear()
    c = TestClient(create_app())
    assert c.get("/api/docs").status_code == 404
    assert c.get("/api/openapi.json").status_code == 404


def test_protection_check_detects_unprotected_route():
    """위 검사 자체가 동작하는지 확인: 인증 없는 라우트를 몰래 추가하면 잡아내야 한다."""
    from fastapi import APIRouter
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app()
    leak = APIRouter(prefix="/api/v1")
    leak.add_api_route("/leak", lambda: {"secret": True}, methods=["GET"])
    app.include_router(leak)
    assert unprotected_routes(TestClient(app))[0] == ["GET /api/v1/leak"]
