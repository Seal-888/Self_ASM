import os

import pytest
from fastapi.testclient import TestClient

TEST_TOKEN = "test-token-0123456789abcdefghijklmnopqrstuvwxyz"
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")  # 예: postgresql+psycopg://asm:test@127.0.0.1:55432/asm_test


OIDC_ISSUER = "https://idp.test/realms/asm"
OIDC_AUDIENCE = "asm-api"
OIDC_JWKS_URL = "http://idp.internal/realms/asm/certs"


def _clear_caches():
    from app.core import security
    from app.core.config import get_settings
    from app.db import session

    get_settings.cache_clear()
    security._verifiers.clear()
    session.get_engine.cache_clear()
    session._session_factory.cache_clear()


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", TEST_TOKEN)
    monkeypatch.setenv("ASM_ENV", "dev")
    monkeypatch.setenv("OIDC_ISSUER", OIDC_ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", OIDC_AUDIENCE)
    monkeypatch.setenv("OIDC_JWKS_URL", OIDC_JWKS_URL)
    monkeypatch.setenv("OIDC_CLIENT_ID", "asm-web")
    _serve_jwks(monkeypatch)
    if TEST_DATABASE_URL:
        monkeypatch.setenv("DATABASE_URL", TEST_DATABASE_URL)
    _clear_caches()
    yield
    _clear_caches()


# ── OIDC: 테스트용 RSA 키로 서명한 JWT (Keycloak 없이) ─────────────


@pytest.fixture(scope="session")
def rsa_keys():
    from cryptography.hazmat.primitives.asymmetric import rsa

    return {"kid-1": rsa.generate_private_key(public_exponent=65537, key_size=2048),
            "other": rsa.generate_private_key(public_exponent=65537, key_size=2048)}  # fmt: skip


_JWKS: dict = {"keys": []}
JWKS_FETCHES: list[str] = []


def _serve_jwks(monkeypatch):
    """PyJWKClient의 네트워크 호출을 대체: 현재 _JWKS를 돌려준다."""
    import jwt

    def fetch_data(self):
        JWKS_FETCHES.append(self.uri)
        return _JWKS

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fetch_data)


def publish_jwks(keys: dict) -> None:
    import json

    from jwt.algorithms import RSAAlgorithm

    _JWKS["keys"] = [{**json.loads(RSAAlgorithm.to_jwk(k.public_key())), "kid": kid, "use": "sig", "alg": "RS256"}
                     for kid, k in keys.items()]  # fmt: skip


def make_token(key, kid: str = "kid-1", alg: str = "RS256", **claims) -> str:
    import time

    import jwt

    now = int(time.time())
    body = {"iss": OIDC_ISSUER, "aud": OIDC_AUDIENCE, "sub": "user-1", "iat": now, "exp": now + 300,
            "email": "user1@example.com", "email_verified": True, "preferred_username": "user1"} | claims  # fmt: skip
    body = {k: v for k, v in body.items() if v is not None}
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid})


@pytest.fixture
def oidc(rsa_keys):
    """OIDC 토큰 발급기. publish된 키는 kid-1만 (other는 '모르는 키' 시험용)."""
    publish_jwks({"kid-1": rsa_keys["kid-1"]})
    JWKS_FETCHES.clear()

    class Issuer:
        keys = rsa_keys

        @staticmethod
        def token(**claims) -> str:
            return make_token(rsa_keys["kid-1"], **claims)

        @staticmethod
        def headers(**claims) -> dict[str, str]:
            return {"Authorization": f"Bearer {make_token(rsa_keys['kid-1'], **claims)}"}

    return Issuer


@pytest.fixture
def make_user(db, oidc):
    """앱 DB에 사용자를 만들고 그 사용자의 토큰 헤더를 돌려준다: make_user("operator", teams=[team_id])."""
    from app.models import Team, User

    counter = {"n": 0}

    def _make(role: str | None, teams: list[int] | None = None, active: bool = True, **claims) -> dict[str, str]:
        counter["n"] += 1
        sub = claims.pop("sub", f"{role or 'norole'}-{counter['n']}")
        email = claims.pop("email", f"{sub}@example.com")
        user = User(issuer=OIDC_ISSUER, sub=sub, email=email, role=role, active=active)
        user.teams = [db.get(Team, t) for t in teams or []]
        db.add(user)
        db.commit()
        return oidc.headers(sub=sub, email=email, **claims)

    return _make


@pytest.fixture
def client():
    from app.main import create_app

    return TestClient(create_app())


@pytest.fixture
def auth_headers():
    return {"Authorization": f"Bearer {TEST_TOKEN}"}


# ── DB / Redis가 필요한 테스트 ────────────────────────────


@pytest.fixture(scope="session")
def _migrated():
    if not TEST_DATABASE_URL:
        pytest.skip("TEST_DATABASE_URL not set (PostgreSQL 필요)")
    from alembic import command
    from alembic.config import Config

    os.environ["DATABASE_URL"] = TEST_DATABASE_URL
    os.environ.setdefault("ADMIN_TOKEN", TEST_TOKEN)
    _clear_caches()
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(os.path.dirname(__file__), "..", "migrations"))
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    return True


@pytest.fixture
def db(_migrated):
    from sqlalchemy import text

    from app.db.base import Base
    from app.db.session import _session_factory, get_engine

    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with get_engine().begin() as conn:
        conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    session = _session_factory()()
    yield session
    session.close()


@pytest.fixture
def fake_redis(monkeypatch):
    import fakeredis

    from app.worker import progress

    r = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(progress, "get_redis", lambda: r)
    return r


@pytest.fixture
def enqueued(monkeypatch):
    """Celery 대신 큐에 넣은 job id를 기록한다."""
    from app.worker import dispatch

    calls: list[int] = []
    revoked: list[str] = []
    monkeypatch.setattr(dispatch, "enqueue_scan", lambda job_id: calls.append(job_id) or f"task-{job_id}")
    monkeypatch.setattr(dispatch, "revoke", lambda task_id: revoked.append(task_id))
    reports: list[int] = []
    monkeypatch.setattr(dispatch, "enqueue_report", lambda job_id: reports.append(job_id) or f"report-{job_id}")
    aws: list[tuple[int, str]] = []
    monkeypatch.setattr(dispatch, "enqueue_aws", lambda job_id, kind: aws.append((job_id, kind)) or f"aws-{job_id}")
    return {"jobs": calls, "revoked": revoked, "reports": reports, "aws": aws}


@pytest.fixture
def api(db, fake_redis, enqueued, client, auth_headers):
    """인증 헤더가 붙은 TestClient."""
    client.headers.update(auth_headers)
    return client


# ── 랩(172.30.0.0/24) fixture 출력으로 돌리는 스캔 ──
@pytest.fixture
def lab(db, monkeypatch):
    from app.core.config import get_settings
    from app.models import ScopeRuleModel, Target
    from tests.fake_tools import FX

    monkeypatch.setenv("SCAN_ALLOW_PRIVATE", "true")
    monkeypatch.setenv("NMAP_SERVICES_PATH", str(FX / "nmap-services.sample"))
    get_settings.cache_clear()
    db.add(ScopeRuleModel(cidr="172.30.0.0/24", type="allow"))
    target = Target(value="172.30.0.8/29", tags=[])
    db.add(target)
    db.commit()
    return target


@pytest.fixture
def lab_api(api, monkeypatch):
    from app.core.config import get_settings
    from app.worker import pipeline
    from tests.fake_tools import FX, FakeRunner

    monkeypatch.setenv("SCAN_ALLOW_PRIVATE", "true")
    monkeypatch.setenv("NMAP_SERVICES_PATH", str(FX / "nmap-services.sample"))
    get_settings.cache_clear()
    monkeypatch.setattr(pipeline, "TOOL_RUNNER", FakeRunner())
    assert api.post("/api/v1/scope", json={"cidr": "172.30.0.0/24", "type": "allow"}).status_code == 201
    target = api.post("/api/v1/targets", json={"value": "172.30.0.8/29", "label": "lab"}).json()
    return api, target
