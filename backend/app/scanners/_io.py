import tempfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def input_file(lines: Iterable[str]) -> Iterator[str]:
    """도구 입력 목록을 임시 파일로 넘긴다 (인자 길이 제한과 인자 주입을 함께 피한다)."""
    with tempfile.TemporaryDirectory(prefix="asm-") as d:
        path = Path(d) / "input.txt"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        yield str(path)
