import os

import pytest
from fastapi.testclient import TestClient

TEST_TOKEN = "test-token-0123456789abcdefghijklmnopqrstuvwxyz"
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")  # 예: postgresql+psycopg://asm:test@127.0.0.1:55432/asm_test


def _clear_caches():
    from app.core.config import get_settings
    from app.db import session

    get_settings.cache_clear()
    session.get_engine.cache_clear()
    session._session_factory.cache_clear()


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", TEST_TOKEN)
    monkeypatch.setenv("ASM_ENV", "dev")
    if TEST_DATABASE_URL:
        monkeypatch.setenv("DATABASE_URL", TEST_DATABASE_URL)
    _clear_caches()
    yield
    _clear_caches()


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
