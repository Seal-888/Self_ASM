from app.scanners._io import input_file
from app.scanners.base import ScanContext, Scanner, StageResult
from app.scanners.parsers import parse_tlsx

COMMON_TLS_PORTS = frozenset({443, 465, 636, 853, 990, 992, 993, 994, 995, 2376, 4443, 5986, 6443, 8443, 8834, 9443, 10250})


def tls_candidates(ctx: ScanContext) -> list[str]:
    targets = set()
    for svc in ctx.all("services"):
        if svc.tunnel == "ssl" or (svc.service or "").startswith(("ssl", "https")) or svc.port in COMMON_TLS_PORTS:
            targets.add((svc.ip, svc.port))
    for ep in ctx.all("web_endpoints"):
        if ep.scheme == "https":
            targets.add((ep.ip, ep.port))
    if not ctx.all("services"):  # nmap 단계가 실패했을 때의 대체 경로
        targets.update((op.ip, op.port) for op in ctx.all("open_ports") if op.port in COMMON_TLS_PORTS)
    return sorted(f"[{ip}]:{p}" if ip.version == 6 else f"{ip}:{p}" for ip, p in targets)


class TlsxScanner(Scanner):
    """④ TLS 점검: 지원 버전 열거, 인증서(만료/자체서명), 협상된 cipher."""

    name = "tlsx"

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(tls_candidates(ctx))

    def run(self, ctx: ScanContext) -> StageResult:
        s = self.settings
        with input_file(tls_candidates(ctx)) as path:
            args = [
                "tlsx", "-list", path, "-json", "-silent", "-no-color", "-disable-update-check",
                "-version-enum", "-tls-version", "-cipher", "-expired", "-self-signed", "-mismatched",
                "-hash", "sha256", "-probe-status", "-concurrency", "10", "-timeout", "10", "-retry", "1",
            ]  # fmt: skip
            out = self.exec(args, timeout_s=s.timeout_tlsx_s)
        return StageResult(stage=self.name, certificates=parse_tlsx(out, now=ctx.started_at))
