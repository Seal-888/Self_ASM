import pytest

from app.scanners.base import ToolError, run_tool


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
