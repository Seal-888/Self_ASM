"""커밋된 frontend/openapi.json이 현재 API와 같아야 한다 (프론트 타입이 API와 어긋나지 않게)."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
COMMITTED = ROOT / "frontend" / "openapi.json"


@pytest.mark.skipif(not COMMITTED.exists(), reason="frontend/ 없이 backend만 체크아웃한 경우")
def test_committed_openapi_is_up_to_date():
    spec = importlib.util.spec_from_file_location("export_openapi", ROOT / "backend" / "scripts" / "export_openapi.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert COMMITTED.read_text() == mod.render(), "API가 바뀌었습니다: cd frontend && npm run gen:api"
