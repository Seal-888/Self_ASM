"""팀 스코프 격리 (D-052): 사용자는 자기 팀 allow 규칙 안(어떤 deny에도 걸리지 않는)의 대상만 보고 스캔한다."""

import pytest
from sqlalchemy import select

A_NET, B_NET, GLOBAL_NET, DENY_NET = "52.95.110.0/24", "52.95.120.0/24", "52.95.130.0/24", "52.95.110.128/28"
A_IP, A_DENIED_IP, B_IP, GLOBAL_IP = "52.95.110.10", "52.95.110.130", "52.95.120.5", "52.95.130.1"


@pytest.fixture
def world(db, fake_redis, enqueued, make_user, auth_headers):
    from app.models import AwsAccount, AwsResource, Change, Finding, Host, ScanJob, ScopeRuleModel, Service, Target, Team

    team_a, team_b = Team(name="team-a"), Team(name="team-b")
    db.add_all([team_a, team_b])
    db.flush()
    db.add_all([
        ScopeRuleModel(cidr=A_NET, type="allow", owner_team_id=team_a.id),
        ScopeRuleModel(cidr=B_NET, type="allow", owner_team_id=team_b.id),
        ScopeRuleModel(cidr=GLOBAL_NET, type="allow"),
        ScopeRuleModel(cidr=DENY_NET, type="deny"),  # 전역 deny: 팀 A 대역 안이지만 숨겨야 한다
    ])  # fmt: skip
    hosts = {ip: Host(ip=ip) for ip in (A_IP, A_DENIED_IP, B_IP, GLOBAL_IP)}
    db.add_all(hosts.values())
    db.flush()
    findings = {}
    for i, (ip, h) in enumerate(hosts.items()):
        db.add(Service(host_id=h.id, port=443, protocol="tcp", state="open"))
        findings[ip] = Finding(host_id=h.id, source="nuclei", rule_id=f"r{i}", title=f"f-{ip}", severity="high", fingerprint=f"fp{i}")
        h.risk_score = 50
    acct = AwsAccount(account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/x", external_id="e" * 32, regions=["us-east-1"])
    db.add(acct)
    db.flush()
    res = AwsResource(account_pk=acct.id, arn="arn:aws:s3:::b", resource_type="s3_bucket", region="us-east-1", name="b")
    db.add(res)
    db.flush()
    findings["aws"] = Finding(resource_id=res.id, source="prowler", rule_id="s3_x", title="hostless", severity="high", fingerprint="fpaws")
    db.add_all(findings.values())
    targets = {v: Target(value=v, tags=[]) for v in ("52.95.110.0/25", A_NET, B_NET, GLOBAL_NET)}  # A_NET 전체는 deny와 겹침
    db.add_all(targets.values())
    db.flush()
    jobs = {v: ScanJob(target_id=t.id, profile="quick", status="succeeded", progress={}) for v, t in targets.items()}
    db.add_all(jobs.values())
    db.flush()
    for v, j in jobs.items():
        db.add(Change(scan_job_id=j.id, change_type="new_host", ref_table="hosts", ref_id=1, detail={"target": v}))
    db.commit()
    return {
        "a": make_user("operator", teams=[team_a.id]),
        "b": make_user("viewer", teams=[team_b.id]),
        "ab": make_user("viewer", teams=[team_a.id, team_b.id]),
        "none": make_user("operator", teams=[]),
        "admin": make_user("admin"),
        "break-glass": auth_headers,
        "hosts": {ip: h.id for ip, h in hosts.items()},
        "findings": {k: f.id for k, f in findings.items()},
        "targets": {v: t.id for v, t in targets.items()},
        "jobs": {v: j.id for v, j in jobs.items()},
        "teams": {"a": team_a.id, "b": team_b.id},
    }


def _get(client, path, h, **params):
    r = client.get(path, headers=h, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_hosts_are_filtered_by_team(client, world):
    ips = lambda who: sorted(h["ip"] for h in _get(client, "/api/v1/hosts", world[who])["items"])  # noqa: E731
    assert ips("a") == [A_IP]  # deny에 걸린 .130은 팀 A 대역이지만 숨김
    assert ips("b") == [B_IP]
    assert ips("ab") == [A_IP, B_IP]
    assert ips("none") == []
    assert ips("admin") == sorted([A_IP, A_DENIED_IP, B_IP, GLOBAL_IP])
    assert ips("break-glass") == ips("admin")


def test_out_of_scope_objects_are_404_not_403(client, world):
    h = world["a"]
    assert client.get(f"/api/v1/hosts/{world['hosts'][A_IP]}", headers=h).status_code == 200
    for ip in (A_DENIED_IP, B_IP, GLOBAL_IP):
        assert client.get(f"/api/v1/hosts/{world['hosts'][ip]}", headers=h).status_code == 404
    assert client.get(f"/api/v1/targets/{world['targets'][B_NET]}", headers=h).status_code == 404
    assert client.get(f"/api/v1/scans/{world['jobs'][B_NET]}", headers=h).status_code == 404
    assert client.get(f"/api/v1/scans/{world['jobs'][B_NET]}/report", headers=h).status_code == 404
    assert client.get(f"/api/v1/scans/{world['jobs'][B_NET]}/report.html", headers=h).status_code == 404


def test_findings_list_and_patch(client, world):
    titles = lambda who: sorted(f["title"] for f in _get(client, "/api/v1/findings", world[who])["items"])  # noqa: E731
    assert titles("a") == [f"f-{A_IP}"]
    assert titles("b") == [f"f-{B_IP}"]
    assert "hostless" in titles("admin")  # 호스트 없는 AWS finding은 admin 전용
    fid = world["findings"]
    assert client.patch(f"/api/v1/findings/{fid[A_IP]}", json={"status": "accepted"}, headers=world["a"]).status_code == 200
    assert client.patch(f"/api/v1/findings/{fid[B_IP]}", json={"status": "accepted"}, headers=world["a"]).status_code == 404
    assert client.patch(f"/api/v1/findings/{fid['aws']}", json={"status": "accepted"}, headers=world["a"]).status_code == 404


def test_targets_scans_and_changes(client, world):
    tv = lambda who: sorted(t["value"] for t in _get(client, "/api/v1/targets", world[who])["items"])  # noqa: E731
    assert tv("a") == ["52.95.110.0/25"]  # /24 전체는 deny 대역과 겹쳐서 숨김
    assert tv("b") == [B_NET]
    sv = lambda who: sorted(s["target_value"] for s in _get(client, "/api/v1/scans", world[who])["items"])  # noqa: E731
    assert sv("a") == ["52.95.110.0/25"]
    assert len(_get(client, "/api/v1/scans", world["admin"])["items"]) == 4
    cv = lambda who: sorted(c["target_value"] for c in _get(client, "/api/v1/changes", world[who])["items"])  # noqa: E731
    assert cv("b") == [B_NET]


def test_overview_counts_only_team_scope(client, world):
    o = _get(client, "/api/v1/overview", world["a"])
    assert (o["hosts"], o["exposed_hosts"], o["open_ports"], o["open_findings"]) == (1, 1, 1, 1)
    assert o["scans_by_status"] == {"succeeded": 1}
    assert [h["ip"] for h in o["top_hosts"]] == [A_IP]
    a = _get(client, "/api/v1/overview", world["admin"])
    assert (a["hosts"], a["open_findings"]) == (4, 5)  # hostless AWS finding 포함


def test_exports_are_filtered(client, world):
    for path in ("/api/v1/export/hosts.csv", "/api/v1/export/findings.csv"):
        body = client.get(path, headers=world["b"]).text
        assert B_IP in body and A_IP not in body and GLOBAL_IP not in body


def test_scan_request_only_for_visible_targets(client, world, monkeypatch, enqueued):
    ok = client.post("/api/v1/scans", json={"target_id": world["targets"]["52.95.110.0/25"], "profile": "quick"}, headers=world["a"])
    assert ok.status_code == 202, ok.text
    for v in (B_NET, GLOBAL_NET, A_NET):
        r = client.post("/api/v1/scans", json={"target_id": world["targets"][v], "profile": "quick"}, headers=world["a"])
        assert r.status_code == 404
    assert client.post(f"/api/v1/scans/{world['jobs'][B_NET]}/cancel", headers=world["a"]).status_code == 404


def test_scope_list_shows_only_own_team_rules(client, world):
    cidrs = lambda who: sorted(r["cidr"] for r in client.get("/api/v1/scope", headers=world[who]).json())  # noqa: E731
    assert cidrs("a") == [A_NET]
    assert cidrs("ab") == [A_NET, B_NET]
    assert cidrs("none") == []
    assert len(cidrs("admin")) == 4


def test_team_membership_change_takes_effect_immediately(client, world, db):
    from app.models import User

    h = world["b"]
    assert [x["ip"] for x in _get(client, "/api/v1/hosts", h)["items"]] == [B_IP]
    uid = client.get("/api/v1/me", headers=h).json()["user_id"]
    r = client.patch(f"/api/v1/users/{uid}", json={"team_ids": [world["teams"]["a"]]}, headers=world["admin"])
    assert r.status_code == 200
    assert [x["ip"] for x in _get(client, "/api/v1/hosts", h)["items"]] == [A_IP]
    assert db.scalar(select(User.id).where(User.id == uid))
