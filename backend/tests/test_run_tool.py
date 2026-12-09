import time

import pytest

from app.scanners.base import ToolCancelled, ToolError, run_tool


def test_run_tool_rejects_string_command():
    with pytest.raises(ToolError):
        run_tool("echo hi", timeout_s=5)  # type: ignore[arg-type]


def test_run_tool_does_not_use_shell():
    # 셸 메타문자가 해석되지 않고 그대로 인자로 전달되어야 한다
    out = run_tool(["echo", "1.2.3.4; id"], timeout_s=5)
    assert out.strip() == "1.2.3.4; id"


def test_run_tool_missing_binary():
    with pytest.raises(ToolError, match="not installed"):
        run_tool(["definitely-not-a-real-binary-xyz"], timeout_s=5)


def test_run_tool_timeout():
    with pytest.raises(ToolError, match="timed out"):
        run_tool(["sleep", "5"], timeout_s=1)


def test_run_tool_nonzero_exit():
    with pytest.raises(ToolError, match="exited with 3"):
        run_tool(["sh", "-c", "exit 3"], timeout_s=5)


def test_run_tool_stdin_is_closed_when_not_given():
    """ProjectDiscovery 도구는 stdin이 TTY가 아니면 stdin에서 대상을 읽으려고 기다린다.
    stdin을 /dev/null로 주지 않으면 영원히 멈춘다 (실제로 겪은 문제)."""
    start = time.monotonic()
    assert run_tool(["cat"], timeout_s=5) == ""
    assert time.monotonic() - start < 3


def test_run_tool_passes_stdin():
    assert run_tool(["cat"], timeout_s=5, stdin="a\nb\n") == "a\nb\n"


def test_run_tool_cancel_kills_process():
    start = time.monotonic()
    flag = {"n": 0}

    def should_cancel():
        flag["n"] += 1
        return flag["n"] >= 2

    with pytest.raises(ToolCancelled):
        run_tool(["sleep", "30"], timeout_s=60, should_cancel=should_cancel)
    assert time.monotonic() - start < 5


def test_run_tool_error_strips_ansi_colors():
    with pytest.raises(ToolError) as e:
        run_tool(["sh", "-c", "printf '[\\033[1;31mFTL\\033[0m] boom' >&2; exit 1"], timeout_s=5)
    assert str(e.value) == "sh exited with 1: [FTL] boom"
