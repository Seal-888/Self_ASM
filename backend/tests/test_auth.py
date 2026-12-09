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


def test_api_accepts_admin_token(client, auth_headers):
    r = client.get("/api/v1/me", headers=auth_headers)
    assert r.status_code == 200
    assert r.json() == {"subject": "admin", "roles": ["admin"], "auth_method": "admin_token"}


def test_every_api_route_is_protected(client):
    """새 라우트가 추가돼도 /api/v1 아래는 전부 인증을 요구해야 한다 (회귀 방지)."""
    from fastapi.routing import APIRoute

    for route in client.app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/api/v1"):
            for method in route.methods - {"HEAD", "OPTIONS"}:
                r = client.request(method, route.path.replace("{", "").replace("}", ""))
                assert r.status_code == 401, f"{method} {route.path} is not protected"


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
