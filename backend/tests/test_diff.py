"""compute_changes 단위 테스트 (DB 불필요)."""

from app.worker.diff import compute_changes


def snap(services=None, findings=None, *, ports="all", stages_ok=("naabu", "nmap", "rules", "nuclei", "tlsx", "httpx"),
         stage_errors=(), profile="standard"):  # fmt: skip
    services = services or {}
    hosts = {k.rpartition(":")[0]: i for i, k in enumerate(services, 1)}
    return {"version": 2, "profile": profile, "ports_scanned": ports, "stages_ok": list(stages_ok),
            "stage_errors": list(stage_errors), "hosts": hosts, "services": services, "findings": findings or {}}  # fmt: skip


def F(id_, source="nuclei", port=443, sev="high"):  # noqa: N802
    return {"id": id_, "ip": "203.0.113.5", "port": port, "source": source, "rule_id": f"r{id_}", "title": f"t{id_}", "severity": sev}


SVC = {"203.0.113.5:443": {"id": 1, "service": "https", "product": "nginx", "version": "1.25.0"}}


def types(changes):
    return sorted(c.change_type for c in changes)


def test_old_format_previous_snapshot_is_baseline():
    out = compute_changes({"open_ports": ["203.0.113.5:443"]}, snap(SVC, {"a": F(1)}))
    assert types(out) == ["new_finding", "new_host", "new_port"] and all(c.detail["baseline"] for c in out)


def test_version_change():
    cur = {"203.0.113.5:443": {**SVC["203.0.113.5:443"], "version": "1.27.0"}}
    out = compute_changes(snap(SVC), snap(cur))
    assert types(out) == ["version_changed"]
    assert out[0].detail == {"ip": "203.0.113.5", "port": 443, "before": "nginx 1.25.0", "after": "nginx 1.27.0"}


def test_unknown_version_is_not_a_change():
    cur = {"203.0.113.5:443": {**SVC["203.0.113.5:443"], "version": None}}
    assert compute_changes(snap(SVC), snap(cur)) == []


def test_port_outside_scanned_range_is_not_closed():
    prev = snap({**SVC, "203.0.113.5:8443": {"id": 2}})
    out = compute_changes(prev, snap(SVC, ports=[22, 80, 443]))  # quick 스캔은 8443을 보지 않았다
    assert out == []
    assert types(compute_changes(prev, snap(SVC, ports="all"))) == ["closed_port"]


def test_quick_scan_does_not_resolve_nuclei_findings():
    prev = snap(SVC, {"a": F(1, "nuclei")})
    quick = snap(SVC, ports=[443], stages_ok=("naabu", "nmap", "httpx", "tlsx", "rules"), profile="quick")
    assert compute_changes(prev, quick) == []
    full = snap(SVC)
    out = compute_changes(prev, full)
    assert types(out) == ["resolved_finding"] and out[0].detail["reason"] == "not_detected"


def test_failed_stage_does_not_resolve_its_findings():
    prev = snap(SVC, {"a": F(1, "tlsx"), "b": F(2, "rule")})
    cur = snap(SVC, stages_ok=("naabu", "nmap", "httpx", "nuclei", "rules"), stage_errors=("tlsx",))
    assert compute_changes(prev, cur) == []  # tlsx 실패 → tlsx finding 유지, partial → rule finding 유지


def test_new_finding_and_resolved_by_closed_port_even_if_stage_skipped():
    prev = snap(SVC, {"a": F(1, "tlsx")})
    cur = snap({}, {"b": F(2, "rule", port=None)}, stages_ok=("naabu", "rules"))
    out = compute_changes(prev, cur)
    assert types(out) == ["closed_port", "new_finding", "resolved_finding"]
    assert next(c for c in out if c.change_type == "resolved_finding").detail["reason"] == "port_closed"
