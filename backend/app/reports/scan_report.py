"""스캔 요약 리포트(HTML). API는 이 HTML을 그대로 내려주고, worker는 같은 HTML을 WeasyPrint로 PDF로 만든다.

외부 리소스(폰트, 이미지, 스크립트)를 쓰지 않는 자기완결 문서다. 모든 값은 html.escape로 이스케이프한다
(finding 제목·증거는 스캔 대상이 제어할 수 있는 값이다).
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from html import escape
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import Change, Finding, Host, ScanJob, ScanSnapshot
from app.models._types import SEVERITIES, SEVERITY_RANK

SEV_COLOR = {"critical": "#db2777", "high": "#f0602a", "medium": "#a16207", "low": "#0d9488", "info": "#7c6fc4"}
CHANGE_LABEL = {
    "new_host": "새 노출 호스트", "new_port": "새 포트", "closed_port": "닫힌 포트", "new_finding": "새 Finding",
    "resolved_finding": "해결된 Finding", "version_changed": "버전 변경",
}  # fmt: skip


def _fmt(dt: datetime | None, tz: str) -> str:
    if dt is None:
        return "—"
    from zoneinfo import ZoneInfo

    return dt.astimezone(ZoneInfo(tz)).strftime("%Y-%m-%d %H:%M") + (f" ({tz})" if tz != "UTC" else " UTC")


def _duration(a: datetime | None, b: datetime | None) -> str:
    if not a or not b:
        return "—"
    s = int((b - a).total_seconds())
    return f"{s // 3600}시간 {s % 3600 // 60}분" if s >= 3600 else f"{s // 60}분 {s % 60}초"


def build_context(db: Session, job: ScanJob, settings: Settings) -> dict[str, Any]:
    snap = db.scalar(select(ScanSnapshot.summary).where(ScanSnapshot.scan_job_id == job.id)) or {}
    if snap.get("version") == 2:
        ids = [f["id"] for f in snap["findings"].values()]
    else:  # Phase 2 이전 스냅샷: 이 스캔에서 마지막으로 본 finding
        ids = list(db.scalars(select(Finding.id).where(Finding.last_scan_job_id == job.id)))
    rows = db.execute(select(Finding, Host.ip).join(Host).where(Finding.id.in_(ids))).all() if ids else []
    findings = sorted(
        ({"severity": f.severity, "title": f.title, "ip": str(ip), "port": f.port, "source": f.source, "rule_id": f.rule_id,
          "status": f.status, "status_note": f.status_note} for f, ip in rows),
        key=lambda x: (-SEVERITY_RANK[x["severity"]], x["ip"], x["port"] or 0),
    )  # fmt: skip
    changes = db.scalars(select(Change).where(Change.scan_job_id == job.id).order_by(Change.id)).all()
    return {
        "job": job,
        "target": str(job.target.value) if job.target else "?",
        "target_label": job.target.label if job.target else None,
        "tz": settings.schedule_timezone,
        "snapshot": snap,
        "findings": findings,
        "by_severity": Counter(f["severity"] for f in findings),
        "changes": changes,
        "generated_at": datetime.now(UTC),
    }


_CSS = """
@page { size: A4; margin: 16mm 14mm; @bottom-right { content: counter(page) " / " counter(pages); font-size: 8pt; color: #64748b; } }
* { box-sizing: border-box; }
body { font-family: "NanumGothic", "Noto Sans KR", "Apple SD Gothic Neo", "Malgun Gothic", sans-serif; color: #0f172a;
       font-size: 9.5pt; line-height: 1.45; margin: 0; }
h1 { font-size: 18pt; margin: 0 0 2mm; } h2 { font-size: 12pt; margin: 7mm 0 2mm; border-bottom: 1px solid #cbd5e1; padding-bottom: 1mm; }
.muted { color: #64748b; } .mono { font-family: "DejaVu Sans Mono", monospace; font-size: 8.5pt; }
table { width: 100%; border-collapse: collapse; } th, td { text-align: left; padding: 1.4mm 2mm; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
th { font-size: 8pt; color: #475569; text-transform: uppercase; letter-spacing: .03em; background: #f8fafc; }
tr { page-break-inside: avoid; }
.kv td:first-child { width: 32mm; color: #64748b; }
.tiles { display: flex; gap: 3mm; } .tile { flex: 1; border: 1px solid #e2e8f0; border-radius: 2mm; padding: 2.5mm 3mm; }
.tile b { display: block; font-size: 16pt; }
.sev { display: inline-block; padding: 0.3mm 2mm; border-radius: 9mm; color: #fff; font-size: 8pt; font-weight: bold; }
.status { font-size: 8pt; } .err { color: #be123c; }
"""


def _sev(s: str) -> str:
    return f'<span class="sev" style="background:{SEV_COLOR.get(s, "#64748b")}">{escape(s.capitalize())}</span>'


def _change_text(c: Change) -> str:
    d = c.detail
    where = f"{d.get('ip', '')}" + (f":{d['port']}" if d.get("port") else "")
    extra = {
        "new_finding": f" · {d.get('title', '')}", "resolved_finding": f" · {d.get('title', '')}",
        "version_changed": f" · {d.get('before', '')} → {d.get('after', '')}", "new_port": f" · {d.get('service') or ''}",
    }.get(c.change_type, "")  # fmt: skip
    return escape(where + extra)


def render_html(ctx: dict[str, Any]) -> str:
    job: ScanJob = ctx["job"]
    snap, tz = ctx["snapshot"], ctx["tz"]
    stats = job.stats or {}
    e = escape
    sev_tiles = "".join(f'<div class="tile">{_sev(s)}<b>{ctx["by_severity"].get(s, 0)}</b></div>' for s in SEVERITIES)
    services = snap.get("services") or {}
    svc_rows = (
        "".join(
            f"<tr><td class='mono'>{e(k)}</td><td>{e(v.get('service') or '—')}</td>"
            f"<td>{e(' '.join(filter(None, (v.get('product'), v.get('version')))) or '—')}</td></tr>"
            for k, v in services.items()
        )
        or "<tr><td colspan='3' class='muted'>열린 포트 없음</td></tr>"
    )
    if not services and snap.get("open_ports"):
        svc_rows = "".join(f"<tr><td class='mono'>{e(p)}</td><td>—</td><td>—</td></tr>" for p in snap["open_ports"])
    f_rows = (
        "".join(
            f"<tr><td>{_sev(f['severity'])}</td><td>{e(f['title'])}<div class='muted mono'>{e(f['rule_id'])} · {e(f['source'])}</div></td>"
            f"<td class='mono'>{e(f['ip'])}{':' + str(f['port']) if f['port'] else ''}</td>"
            f"<td class='status'>{e(f['status'])}{'<div class=muted>' + e(f['status_note']) + '</div>' if f['status_note'] else ''}</td></tr>"
            for f in ctx["findings"]
        )
        or "<tr><td colspan='4' class='muted'>Finding 없음</td></tr>"
    )
    counts = Counter(c.change_type for c in ctx["changes"])
    baseline = any(c.detail.get("baseline") for c in ctx["changes"])
    ch_rows = (
        "".join(
            f"<tr><td>{e(CHANGE_LABEL.get(c.change_type, c.change_type))}</td><td>{_change_text(c)}"
            f"{' ' + _sev(c.detail['severity']) if c.detail.get('severity') else ''}</td></tr>"
            for c in ctx["changes"][:300]
        )
        or "<tr><td colspan='2' class='muted'>직전 성공 스캔 대비 변화 없음</td></tr>"
    )
    stage_errors = stats.get("stage_errors") or {}
    err_html = ""
    if job.error or stage_errors:
        items = ([f"<li class='err'>{e(job.error)}</li>"] if job.error else []) + [
            f"<li><b>{e(k)}</b>: <span class='mono'>{e(v)}</span></li>" for k, v in stage_errors.items()
        ]
        err_html = f"<h2>오류</h2><ul>{''.join(items)}</ul>"
    label = f" ({e(ctx['target_label'])})" if ctx["target_label"] else ""
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><title>ASM 스캔 리포트 #{job.id} — {e(ctx["target"])}</title>
<style>{_CSS}</style></head><body>
<h1>스캔 요약 리포트 #{job.id}</h1>
<p class="muted">대상 <span class="mono">{e(ctx["target"])}</span>{label} · 생성 {_fmt(ctx["generated_at"], tz)}</p>
<table class="kv">
<tr><td>프로파일</td><td>{e(job.profile)}</td></tr>
<tr><td>상태</td><td>{e(job.status)}</td></tr>
<tr><td>요청</td><td>{e(job.requested_by or "—")} · {_fmt(job.created_at, tz)}</td></tr>
<tr><td>실행</td><td>{_fmt(job.started_at, tz)} ~ {_fmt(job.finished_at, tz)} ({_duration(job.started_at, job.finished_at)})</td></tr>
<tr><td>범위</td><td>IP {stats.get("targets", "—")}개 · 호스트당 포트 {e(str(stats.get("ports_per_host", "—")))}</td></tr>
</table>
<h2>요약</h2>
<div class="tiles">
<div class="tile">노출 호스트<b>{snap.get("hosts_with_open_ports", stats.get("hosts_up", 0))}</b></div>
<div class="tile">열린 포트<b>{len(snap.get("open_ports", []))}</b></div>
<div class="tile">웹 엔드포인트<b>{snap.get("web_endpoints", 0)}</b></div>
<div class="tile">인증서<b>{snap.get("certificates", 0)}</b></div>
</div>
<p class="muted">이 스캔에서 확인한 Finding (심각도별)</p>
<div class="tiles">{sev_tiles}</div>
<h2>변화 (직전 성공 스캔 대비){" — 첫 스캔(기준선)" if baseline else ""}</h2>
<p class="muted">{e(", ".join(f"{CHANGE_LABEL.get(k, k)} {v}" for k, v in counts.items()) or "변화 없음")}</p>
<table><thead><tr><th>유형</th><th>내용</th></tr></thead><tbody>{ch_rows}</tbody></table>
<h2>Finding ({len(ctx["findings"])})</h2>
<p class="muted">상태는 리포트 생성 시점 기준입니다.</p>
<table><thead><tr><th>심각도</th><th>제목</th><th>위치</th><th>상태</th></tr></thead><tbody>{f_rows}</tbody></table>
<h2>열린 포트 / 서비스</h2>
<table><thead><tr><th>위치</th><th>서비스</th><th>제품 / 버전</th></tr></thead><tbody>{svc_rows}</tbody></table>
{err_html}
</body></html>"""


def render_scan_report(db: Session, job: ScanJob, settings: Settings) -> str:
    return render_html(build_context(db, job, settings))
