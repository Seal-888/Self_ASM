"""사용자·팀 관리와 감사 로그 조회 API (admin 전용)."""

from sqlalchemy import select


def test_admin_assigns_role_and_teams(client, db, make_user, oidc):
    from app.models import AuditLog

    admin = make_user("admin")
    assert client.get("/api/v1/me", headers=oidc.headers(sub="newbie", email="newbie@example.com")).json()["role"] is None
    pending = client.get("/api/v1/users", params={"no_role": True}, headers=admin).json()
    assert [u["email"] for u in pending["items"]] == ["newbie@example.com"]
    uid = pending["items"][0]["id"]

    team = client.post("/api/v1/teams", json={"name": "web", "description": "웹 서비스팀"}, headers=admin).json()
    assert client.post("/api/v1/teams", json={"name": "web"}, headers=admin).status_code == 409
    r = client.patch(f"/api/v1/users/{uid}", json={"role": "operator", "team_ids": [team["id"]]}, headers=admin)
    assert r.status_code == 200
    assert (r.json()["role"], [t["name"] for t in r.json()["teams"]]) == ("operator", ["web"])
    me = client.get("/api/v1/me", headers=oidc.headers(sub="newbie", email="newbie@example.com")).json()
    assert (me["role"], me["teams"]) == ("operator", [{"id": team["id"], "name": "web"}])

    log = db.scalars(select(AuditLog).where(AuditLog.action == "user.update")).one()
    assert log.detail["role"] == {"from": None, "to": "operator"} and log.detail["team_ids"] == {"from": [], "to": [team["id"]]}
    assert log.actor.startswith("admin-")

    assert client.patch(f"/api/v1/users/{uid}", json={"team_ids": [99999]}, headers=admin).status_code == 422
    # role: null → 권한 회수, 필드를 안 보내면 그대로
    assert client.patch(f"/api/v1/users/{uid}", json={"active": False}, headers=admin).json()["role"] == "operator"
    assert client.patch(f"/api/v1/users/{uid}", json={"role": None}, headers=admin).json()["role"] is None


def test_admin_cannot_lock_themselves_out(client, db, make_user):
    admin = make_user("admin")
    uid = client.get("/api/v1/me", headers=admin).json()["user_id"]
    for body, code in (({"role": "viewer"}, "self_demotion"), ({"role": None}, "self_demotion"), ({"active": False}, "self_deactivation")):
        r = client.patch(f"/api/v1/users/{uid}", json=body, headers=admin)
        assert r.status_code == 409 and r.json()["detail"]["code"] == code


def test_team_delete_blocked_while_it_owns_rules(client, db, make_user):
    admin = make_user("admin")
    team = client.post("/api/v1/teams", json={"name": "data"}, headers=admin).json()
    rule = client.post("/api/v1/scope", json={"cidr": "52.95.110.0/24", "type": "allow", "owner_team_id": team["id"]}, headers=admin)
    assert rule.status_code == 201 and rule.json()["owner_team_id"] == team["id"]
    # 같은 CIDR이라도 다른 소유자(전역)면 별개 규칙
    assert client.post("/api/v1/scope", json={"cidr": "52.95.110.0/24", "type": "allow"}, headers=admin).status_code == 201
    assert (
        client.post("/api/v1/scope", json={"cidr": "52.95.111.0/24", "type": "allow", "owner_team_id": 99999}, headers=admin).status_code
        == 422
    )
    listed = client.get("/api/v1/teams", headers=admin).json()
    assert [(t["name"], t["rule_count"]) for t in listed] == [("data", 1)]
    r = client.delete(f"/api/v1/teams/{team['id']}", headers=admin)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "team_has_rules"
    assert client.delete(f"/api/v1/scope/{rule.json()['id']}", headers=admin).status_code == 204
    assert client.delete(f"/api/v1/teams/{team['id']}", headers=admin).status_code == 204
    assert client.patch(f"/api/v1/teams/{team['id']}", json={"name": "x"}, headers=admin).status_code == 404


def test_audit_log_query_and_export(client, db, make_user, auth_headers):
    from app.services.audit import audit

    admin = make_user("admin", sub="root", email="root@example.com")
    for i in range(3):
        audit(db, actor="alice@example.com", action="scan.create", object_type="scan_job", object_id=i)
    audit(db, actor="bob@example.com", action="scan.cancel", object_type="scan_job", object_id=1)
    audit(db, actor="bob@example.com", action="scope.create", object_type="scope_rule", object_id=7, detail={"cidr": "=1+2"})
    db.commit()

    page = client.get("/api/v1/audit-logs", params={"action": "scan.", "limit": 2}, headers=admin).json()
    assert page["total"] == 4 and len(page["items"]) == 2
    assert page["items"][0]["action"] == "scan.cancel"  # 최신순
    assert client.get("/api/v1/audit-logs", params={"actor": "bob@example.com"}, headers=admin).json()["total"] == 2
    one = client.get("/api/v1/audit-logs", params={"object_type": "scan_job", "object_id": "1"}, headers=admin).json()
    assert one["total"] == 2
    # 접두어 검색의 와일드카드는 이스케이프된다
    assert client.get("/api/v1/audit-logs", params={"action": "scan%"}, headers=admin).json()["total"] == 0
    facets = client.get("/api/v1/audit-logs/facets", headers=admin).json()
    assert {"scan.create", "scan.cancel", "scope.create"} <= set(facets["actions"])

    csv = client.get("/api/v1/export/audit.csv", params={"actor": "bob@example.com"}, headers=admin)
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv")
    lines = csv.text.lstrip("﻿").strip().splitlines()
    assert lines[0] == "id,created_at,actor,action,object_type,object_id,client_ip,detail" and len(lines) == 3
    assert "'{" in csv.text or '"{' in csv.text  # detail(JSON)
    exported = client.get("/api/v1/audit-logs", params={"action": "export.audit"}, headers=admin).json()["items"]
    assert exported[0]["actor"] == "root@example.com" and exported[0]["detail"] == {"rows": 2}
