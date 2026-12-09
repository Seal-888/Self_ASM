from app.scanners._io import input_file
from app.scanners.base import ScanContext, Scanner, StageResult
from app.scanners.parsers import parse_httpx

# 서비스 식별이 안 되거나 틀려도 웹일 가능성이 높은 포트
COMMON_WEB_PORTS = frozenset(
    {80, 81, 443, 591, 2082, 2083, 2086, 2087, 3000, 4443, 4848, 5000, 5001, 5601, 7001, 7474, 8000,
     8001, 8008, 8080, 8081, 8088, 8443, 8444, 8500, 8834, 8888, 8983, 9000, 9001, 9090, 9200, 9443, 10000, 15672}
)  # fmt: skip


def web_candidates(ctx: ScanContext) -> list[str]:
    services = {(s.ip, s.port): s for s in ctx.all("services")}
    out = set()
    for op in ctx.all("open_ports"):
        svc = services.get((op.ip, op.port))
        name = (svc.service or "") if svc else ""
        if "http" in name or op.port in COMMON_WEB_PORTS:
            host = f"[{op.ip}]" if op.ip.version == 6 else str(op.ip)
            out.add(f"{host}:{op.port}")
    return sorted(out)


class HttpxScanner(Scanner):
    """③ 웹 프로빙: 상태 코드, 제목, 서버, 기술 스택. http/https 둘 다 시도한다."""

    name = "httpx"

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(web_candidates(ctx))

    def run(self, ctx: ScanContext) -> StageResult:
        s = self.settings
        with input_file(web_candidates(ctx)) as path:
            args = [
                "httpx", "-list", path, "-json", "-silent", "-no-color", "-disable-update-check",
                "-status-code", "-title", "-web-server", "-tech-detect", "-no-fallback", "-follow-redirects",
                "-timeout", "10", "-retries", "1", "-rate-limit", str(s.nuclei_rate_limit), "-threads", "10",
            ]  # fmt: skip
            out = self.exec(args, timeout_s=s.timeout_httpx_s)
        return StageResult(stage=self.name, web_endpoints=parse_httpx(out))
