"""OpenAPI 스키마를 stdout(또는 지정 파일)으로 출력한다. 프론트엔드 타입 생성(openapi-typescript)의 입력.

python scripts/export_openapi.py ../frontend/openapi.json
"""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# 스키마만 뽑는 데 실제 비밀값은 필요 없다
os.environ.setdefault("ADMIN_TOKEN", "schema-export-only-" + "x" * 32)
os.environ["ASM_ENV"] = "dev"

from app.main import create_app  # noqa: E402


def render() -> str:
    return json.dumps(create_app().openapi(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    out = render()
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(out)
    else:
        sys.stdout.write(out)
