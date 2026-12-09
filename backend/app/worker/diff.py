"""스캔 완료 시 이전 성공 스캔(같은 대상, succeeded/partial)과 스냅샷을 비교해 changes를 만든다.

판단 원칙 — 이번 스캔이 "확인하지 않은 것"은 사라졌다고 보지 않는다:
- closed_port: 이전에 열려 있었고, 이번 스캔의 포트 범위 안이었는데 열려 있지 않은 포트
  (quick 스캔이 standard에서 찾은 비표준 포트를 '닫힘'으로 만들지 않게)
- resolved_finding: 이전에 있었고 이번에 없으며, 그 finding을 만든 단계가 이번에 정상 실행된 경우
  또는 그 finding의 포트가 이번에 닫힌 경우. quick 스캔(nuclei 생략)은 nuclei finding을 해결하지 않는다.
  규칙(rule) finding은 다른 단계 결과에 의존하므로 단계 오류가 있는 스캔(partial)에서는 해결하지 않는다.
- 이전 스냅샷이 없으면(첫 스캔) 현재 상태 전체를 baseline 변화로 기록한다(detail.baseline = true).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SNAPSHOT_VERSION = 2
SOURCE_STAGE = {"nuclei": "nuclei", "tlsx": "tlsx", "rule": "rules"}


@dataclass
class ChangeSpec:
    change_type: str
    ref_table: str
    ref_id: int
    detail: dict[str, Any] = field(default_factory=dict)


def _port_of(key: str) -> tuple[str, int]:
    ip, _, port = key.rpartition(":")
    return ip, int(port)


def _scanned(port: int, ports_scanned: Any) -> bool:
    return ports_scanned == "all" or port in set(ports_scanned or [])


def _fmt_version(svc: dict) -> str:
    return " ".join(filter(None, (svc.get("product"), svc.get("version"))))


def compute_changes(prev: dict | None, cur: dict) -> list[ChangeSpec]:
    out: list[ChangeSpec] = []
    baseline = prev is None or prev.get("version") != SNAPSHOT_VERSION
    if baseline:
        prev = {"hosts": {}, "services": {}, "findings": {}}
    flag = {"baseline": True} if baseline else {}

    # 호스트
    for ip, hid in cur["hosts"].items():
        if ip not in prev["hosts"]:
            out.append(ChangeSpec("new_host", "hosts", hid, {"ip": ip, **flag}))

    # 포트
    closed_keys: set[str] = set()
    for key, svc in cur["services"].items():
        ip, port = _port_of(key)
        if key not in prev["services"]:
            out.append(ChangeSpec("new_port", "services", svc.get("id") or 0,
                                  {"ip": ip, "port": port, "service": svc.get("service"), **flag}))  # fmt: skip
        else:
            before, after = prev["services"][key], svc
            if before.get("version") and after.get("version") and _fmt_version(before) != _fmt_version(after):
                out.append(ChangeSpec("version_changed", "services", svc.get("id") or 0,
                                      {"ip": ip, "port": port, "before": _fmt_version(before), "after": _fmt_version(after)}))  # fmt: skip
    if not baseline and "naabu" in cur.get("stages_ok", []):
        for key, svc in prev["services"].items():
            ip, port = _port_of(key)
            if key not in cur["services"] and _scanned(port, cur.get("ports_scanned")):
                closed_keys.add(key)
                out.append(ChangeSpec("closed_port", "services", svc.get("id") or 0, {"ip": ip, "port": port}))

    # finding
    for fp, f in cur["findings"].items():
        if fp not in prev["findings"]:
            out.append(ChangeSpec("new_finding", "findings", f["id"], {**_finding_detail(f), **flag}))
    if not baseline:
        stages_ok = set(cur.get("stages_ok", []))
        clean = not cur.get("stage_errors")
        for fp, f in prev["findings"].items():
            if fp in cur["findings"]:
                continue
            port_closed = f.get("port") is not None and f"{f['ip']}:{f['port']}" in closed_keys
            stage_ok = SOURCE_STAGE.get(f["source"]) in stages_ok and (f["source"] != "rule" or clean)
            if port_closed or stage_ok:
                out.append(ChangeSpec("resolved_finding", "findings", f["id"],
                                      {**_finding_detail(f), "reason": "port_closed" if port_closed else "not_detected"}))  # fmt: skip
    return out


def _finding_detail(f: dict) -> dict:
    return {k: f.get(k) for k in ("ip", "port", "title", "severity", "rule_id", "source")}


# ── DB 적용 ──────────────────────────────────────────────


def previous_snapshot(db, job) -> dict | None:
    """같은 대상의 직전 성공(succeeded/partial) 스캔 스냅샷."""
    from sqlalchemy import select

    from app.models import ScanJob, ScanSnapshot

    return db.scalar(
        select(ScanSnapshot.summary)
        .join(ScanJob, ScanJob.id == ScanSnapshot.scan_job_id)
        .where(ScanJob.target_id == job.target_id, ScanJob.id != job.id, ScanJob.status.in_(("succeeded", "partial")))
        .order_by(ScanJob.id.desc())
        .limit(1)
    )


def record_changes(db, job, snapshot: dict) -> list[ChangeSpec]:
    """changes 기록 + 해결된 finding 자동 종료(open → fixed). accepted는 사용자의 결정이므로 건드리지 않는다."""
    from sqlalchemy import update

    from app.models import Change, Finding

    specs = compute_changes(previous_snapshot(db, job), snapshot)
    for c in specs:
        db.add(Change(scan_job_id=job.id, change_type=c.change_type, ref_table=c.ref_table, ref_id=c.ref_id,
                      detail={k: v for k, v in c.detail.items() if v is not None}))  # fmt: skip
    resolved = [c.ref_id for c in specs if c.change_type == "resolved_finding"]
    if resolved:
        db.execute(
            update(Finding)
            .where(Finding.id.in_(resolved), Finding.status == "open")
            .values(status="fixed", status_note=f"자동 해결: 스캔 #{job.id}에서 더 이상 발견되지 않음")
        )
    db.flush()
    return specs
