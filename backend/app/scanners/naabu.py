from app.scanners._io import input_file
from app.scanners.base import ScanContext, Scanner, StageResult
from app.scanners.parsers import parse_naabu
from app.scanners.ports import to_port_spec


class NaabuScanner(Scanner):
    """① TCP 포트 디스커버리. ICMP 기반 생존 확인은 생략한다(-Pn): AWS는 ICMP를 막는 경우가 많다."""

    name = "naabu"

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(ctx.targets)

    def run(self, ctx: ScanContext) -> StageResult:
        s = self.settings
        with input_file(str(ip) for ip in ctx.targets) as path:
            args = [
                "naabu", "-list", path, "-p", to_port_spec(ctx.ports),
                "-scan-type", s.naabu_scan_type, "-Pn",
                "-rate", str(s.naabu_rate), "-c", str(s.naabu_concurrency),
                "-retries", "2", "-timeout", "1000",
                "-json", "-silent", "-no-color", "-disable-update-check",
            ]  # fmt: skip
            out = self.exec(args, timeout_s=s.timeout_naabu_s)
        return StageResult(stage=self.name, open_ports=parse_naabu(out))
