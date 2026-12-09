"""실제 도구 대신 랩에서 받은 출력(fixture)을 돌려주는 실행기. 인자도 검증한다."""

from __future__ import annotations

from pathlib import Path

FX = Path(__file__).parent / "fixtures"
NMAP_BY_IP = {"172.30.0.10": "nmap_lab_web.xml", "172.30.0.11": "nmap_lab_http.xml", "172.30.0.12": "nmap_lab_redis.xml"}


class FakeRunner:
    def __init__(self, *, fail: set[str] | None = None, naabu_override: str | None = None, nuclei_file="nuclei.jsonl"):
        self.calls: list[list[str]] = []
        self.inputs: dict[str, list[str]] = {}
        self.fail = fail or set()
        self.naabu_override = naabu_override
        self.nuclei_file = nuclei_file

    def __call__(self, args, *, timeout_s, stdin=None, should_cancel=None):
        from app.scanners.base import ToolError

        assert isinstance(args, list) and all(isinstance(a, str) for a in args)
        assert timeout_s > 0
        tool = args[0]
        self.calls.append(args)
        if "-list" in args:
            self.inputs[tool] = Path(args[args.index("-list") + 1]).read_text().split()
        if tool in self.fail:
            raise ToolError(f"{tool} exited with 1: simulated failure")
        if tool == "naabu":
            assert "-Pn" in args and "-json" in args
            return self.naabu_override if self.naabu_override is not None else (FX / "naabu.jsonl").read_text()
        if tool == "nmap":
            name = NMAP_BY_IP.get(args[-1])
            return (FX / name).read_text() if name else ""
        if tool == "httpx":
            return (FX / "httpx.jsonl").read_text()
        if tool == "tlsx":
            return (FX / "tlsx.jsonl").read_text()
        if tool == "nuclei":
            excluded = args[args.index("-exclude-tags") + 1].split(",")
            assert {"intrusive", "dos", "fuzz"} <= set(excluded)
            return (FX / self.nuclei_file).read_text()
        raise AssertionError(f"unexpected tool {tool}")

    def tools(self) -> list[str]:
        return [c[0] for c in self.calls]
