from app.scanners._io import input_file
from app.scanners.base import ScanContext, Scanner, StageResult
from app.scanners.parsers import parse_nuclei

SEVERITIES = "info,low,medium,high,critical"


def nuclei_inputs(ctx: ScanContext) -> list[str]:
    """웹은 httpx가 확인한 URL, 그 외 열린 포트는 host:port (네트워크 템플릿용)."""
    inputs = {ep.url for ep in ctx.all("web_endpoints")}
    web = {(ep.ip, ep.port) for ep in ctx.all("web_endpoints")}
    for op in ctx.all("open_ports"):
        if (op.ip, op.port) not in web:
            inputs.add(f"[{op.ip}]:{op.port}" if op.ip.version == 6 else f"{op.ip}:{op.port}")
    return sorted(inputs)


class NucleiScanner(Scanner):
    """⑤ 템플릿 기반 취약점/오설정 점검. intrusive/dos/fuzz 태그는 항상 제외한다."""

    name = "nuclei"

    def applies_to(self, ctx: ScanContext) -> bool:
        return ctx.profile in ("standard", "deep") and bool(nuclei_inputs(ctx))

    def run(self, ctx: ScanContext) -> StageResult:
        s = self.settings
        excluded = s.nuclei_excluded_tags
        if not {"intrusive", "dos", "fuzz"}.issubset(excluded):
            raise ValueError("nuclei_exclude_tags must always include intrusive, dos, fuzz")
        with input_file(nuclei_inputs(ctx)) as path:
            args = [
                "nuclei", "-list", path, "-jsonl", "-silent", "-no-color", "-disable-update-check",
                "-exclude-tags", ",".join(excluded), "-severity", SEVERITIES,
                "-rate-limit", str(s.nuclei_rate_limit), "-concurrency", str(s.nuclei_concurrency),
                "-no-interactsh", "-omit-raw", "-omit-template", "-timeout", "10", "-retries", "1",
            ]  # fmt: skip
            if s.nuclei_templates_dir:
                args += ["-templates", s.nuclei_templates_dir]
            out = self.exec(args, timeout_s=s.timeout_nuclei_s)
        return StageResult(stage=self.name, findings=parse_nuclei(out, keep_info_tags=s.nuclei_info_tags_to_keep))
