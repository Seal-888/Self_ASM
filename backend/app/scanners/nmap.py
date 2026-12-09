from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from app.scanners.base import IPAddress, ScanContext, Scanner, StageResult, ToolCancelled, ToolError
from app.scanners.parsers import parse_nmap_xml

_MAX_PARALLEL_HOSTS = 4


class NmapScanner(Scanner):
    """② 서비스/버전 식별. naabu가 찾은 열린 포트만, 호스트별로 실행한다."""

    name = "nmap"

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(ctx.all("open_ports"))

    def _scan_host(self, ip: IPAddress, ports: list[int]) -> str:
        t = self.settings.timeout_nmap_per_host_s
        args = [
            "nmap", "-sT", "-sV", "-Pn", "-n",
            "-p", ",".join(str(p) for p in sorted(ports)),
            "--version-intensity", "5",
            "--host-timeout", f"{t}s",
            "-oX", "-",
            "-6" if ip.version == 6 else "-4",
            str(ip),
        ]  # fmt: skip
        return self.exec(args, timeout_s=t + 30)

    def run(self, ctx: ScanContext) -> StageResult:
        by_host: dict[IPAddress, list[int]] = defaultdict(list)
        for op in ctx.all("open_ports"):
            by_host[op.ip].append(op.port)

        result = StageResult(stage=self.name)
        with ThreadPoolExecutor(max_workers=_MAX_PARALLEL_HOSTS) as pool:
            futures = {pool.submit(self._scan_host, ip, ports): ip for ip, ports in by_host.items()}
            for fut, ip in futures.items():
                try:
                    result.services.extend(parse_nmap_xml(fut.result()))
                except ToolCancelled:
                    raise
                except (ToolError, ValueError) as e:  # 한 호스트 실패가 전체를 멈추지 않게
                    result.errors.append(f"{ip}: {e}")
        if by_host and len(result.errors) == len(by_host):
            raise ToolError("nmap failed for every host: " + "; ".join(result.errors[:3]))
        return result
