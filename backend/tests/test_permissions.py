"""권한 매트릭스: 역할 × 엔드포인트 (Phase 5, D-051).

- MATRIX는 API의 모든 (메서드, 경로)와 그 최소 역할이다. OpenAPI와 한 줄이라도 다르면 실패한다
  → 새 엔드포인트를 만들면 여기에 역할을 적어야 테스트가 통과한다.
- 각 역할(없음/viewer/operator/admin/break-glass)의 토큰으로 모든 엔드포인트를 호출해
  최소 역할 미만이면 403, 이상이면 403이 아닌지(인가 통과) 확인한다.
  인가를 통과한 뒤의 결과(200/404/422 등)는 여기서 보지 않는다 — 각 기능 테스트의 몫이다.
- 역할이 없는 사용자는 /me를 제외한 모든 엔드포인트에서 403이어야 한다.
  require_role 선언이 빠진 라우트는 이 검사에 걸린다.
"""

import re

import pytest

VIEWER, OPERATOR, ADMIN, AUTHENTICATED = "viewer", "operator", "admin", "authenticated"
RANK = {None: 0, VIEWER: 1, OPERATOR: 2, ADMIN: 3}

MATRIX: dict[tuple[str, str], str] = {
    ("GET", "/api/v1/me"): AUTHENTICATED,
    # scope
    ("GET", "/api/v1/scope"): VIEWER,
    ("POST", "/api/v1/scope"): ADMIN,
    ("DELETE", "/api/v1/scope/{rule_id}"): ADMIN,
    # targets
    ("POST", "/api/v1/targets"): ADMIN,
    ("GET", "/api/v1/targets"): VIEWER,
    ("GET", "/api/v1/targets/{target_id}"): VIEWER,
    ("DELETE", "/api/v1/targets/{target_id}"): ADMIN,
    ("PUT", "/api/v1/targets/{target_id}/schedule"): ADMIN,
    ("GET", "/api/v1/schedule/preview"): VIEWER,
    # scans
    ("POST", "/api/v1/scans"): OPERATOR,
    ("GET", "/api/v1/scans"): VIEWER,
    ("GET", "/api/v1/scans/{scan_id}"): VIEWER,
    ("POST", "/api/v1/scans/{scan_id}/cancel"): OPERATOR,
    ("GET", "/api/v1/scans/{scan_id}/report.html"): VIEWER,
    ("GET", "/api/v1/scans/{scan_id}/report"): VIEWER,
    ("POST", "/api/v1/scans/{scan_id}/report"): OPERATOR,
    ("GET", "/api/v1/scans/{scan_id}/report.pdf"): VIEWER,
    # assets / findings
    ("GET", "/api/v1/hosts"): VIEWER,
    ("GET", "/api/v1/hosts/{host_id}"): VIEWER,
    ("GET", "/api/v1/findings"): VIEWER,
    ("PATCH", "/api/v1/findings/{finding_id}"): OPERATOR,
    ("GET", "/api/v1/overview"): VIEWER,
    ("GET", "/api/v1/changes"): VIEWER,
    # export
    ("GET", "/api/v1/export/findings.csv"): VIEWER,
    ("GET", "/api/v1/export/hosts.csv"): VIEWER,
    ("GET", "/api/v1/export/audit.csv"): ADMIN,
    # settings
    ("GET", "/api/v1/settings/scan"): VIEWER,
    ("PUT", "/api/v1/settings/scan"): ADMIN,
    ("DELETE", "/api/v1/settings/scan"): ADMIN,
    # aws (전부 admin)
    ("POST", "/api/v1/aws/accounts"): ADMIN,
    ("GET", "/api/v1/aws/accounts"): ADMIN,
    ("GET", "/api/v1/aws/accounts/{account_pk}"): ADMIN,
    ("PATCH", "/api/v1/aws/accounts/{account_pk}"): ADMIN,
    ("DELETE", "/api/v1/aws/accounts/{account_pk}"): ADMIN,
    ("POST", "/api/v1/aws/accounts/{account_pk}/verify"): ADMIN,
    ("POST", "/api/v1/aws/accounts/{account_pk}/collect"): ADMIN,
    ("POST", "/api/v1/aws/accounts/{account_pk}/prowler"): ADMIN,
    ("PUT", "/api/v1/aws/accounts/{account_pk}/schedule"): ADMIN,
    ("GET", "/api/v1/aws/jobs"): ADMIN,
    ("GET", "/api/v1/aws/jobs/{job_id}"): ADMIN,
    ("GET", "/api/v1/aws/resources"): ADMIN,
    # users / teams / audit
    ("GET", "/api/v1/users"): ADMIN,
    ("GET", "/api/v1/users/{user_id}"): ADMIN,
    ("PATCH", "/api/v1/users/{user_id}"): ADMIN,
    ("GET", "/api/v1/teams"): ADMIN,
    ("POST", "/api/v1/teams"): ADMIN,
    ("PATCH", "/api/v1/teams/{team_id}"): ADMIN,
    ("DELETE", "/api/v1/teams/{team_id}"): ADMIN,
    ("GET", "/api/v1/audit-logs"): ADMIN,
    ("GET", "/api/v1/audit-logs/facets"): ADMIN,
}

PUBLIC = {("GET", "/healthz"), ("GET", "/readyz"), ("GET", "/api/v1/auth/config")}

# 인가를 통과한 뒤 핸들러가 실패하지 않도록 최소한의 유효한 입력 (실패해도 403만 아니면 된다)
QUERY = {"/api/v1/schedule/preview": {"cron": "0 3 * * *"}}
BODY = {
    ("PATCH", "/api/v1/findings/{finding_id}"): {"status": "accepted"},
    ("PATCH", "/api/v1/users/{user_id}"): {},
    ("PATCH", "/api/v1/teams/{team_id}"): {},
}


def _operations(app) -> set[tuple[str, str]]:
    return {(m.upper(), p) for p, ops in app.openapi()["paths"].items() for m in ops}


def test_matrix_covers_every_endpoint(client):
    ops = _operations(client.app) - PUBLIC
    assert ops - MATRIX.keys() == set(), "새 엔드포인트는 MATRIX에 최소 역할을 적어야 한다"
    assert MATRIX.keys() - ops == set(), "MATRIX에 없는 엔드포인트가 남아 있다"


def _call(client, method: str, path: str, headers: dict):
    concrete = re.sub(r"\{[^}]+\}", "999999", path)
    kwargs = {"headers": headers, "params": QUERY.get(path)}
    if method in ("POST", "PUT", "PATCH") and (method, path) in BODY:
        kwargs["json"] = BODY[(method, path)]
    return client.request(method, concrete, **kwargs)


@pytest.fixture
def role_headers(db, fake_redis, enqueued, make_user, auth_headers):
    return {
        None: make_user(None),
        VIEWER: make_user(VIEWER),
        OPERATOR: make_user(OPERATOR),
        ADMIN: make_user(ADMIN),
        "break-glass": auth_headers,
    }


@pytest.mark.parametrize("role", [None, VIEWER, OPERATOR, ADMIN, "break-glass"])
def test_role_matrix(client, role_headers, role):
    rank = RANK[ADMIN if role == "break-glass" else role]
    wrong = []
    for (method, path), need in sorted(MATRIX.items()):
        r = _call(client, method, path, role_headers[role])
        allowed = need == AUTHENTICATED or rank >= RANK[need]
        if r.status_code == 401 or (r.status_code == 403) == allowed:
            wrong.append(f"{method} {path}: need={need} got={r.status_code}")
    assert wrong == []


def test_forbidden_response_names_required_role(client, role_headers):
    r = client.post("/api/v1/scans", json={"target_id": 1, "profile": "quick"}, headers=role_headers[VIEWER])
    assert r.status_code == 403
    assert r.json()["detail"] == {"code": "forbidden", "message": "requires role operator", "required_role": "operator"}


def test_missing_role_declaration_is_detected(db, make_user):
    """검사 자체의 시험: 인증만 걸리고 역할 선언이 없는 라우트는 '역할 없는 사용자'에게 403이 아니어서 잡힌다."""
    from fastapi.testclient import TestClient

    from app.api.router import api_router
    from app.main import create_app

    leak = api_router.__class__()
    leak.add_api_route("/leak", lambda: {"secret": True}, methods=["GET"])
    api_router.include_router(leak)
    try:
        c = TestClient(create_app())
        r = _call(c, "GET", "/api/v1/leak", make_user(None))
        assert r.status_code == 200  # → test_role_matrix의 None 행에서 실패로 잡힌다
        assert ("GET", "/api/v1/leak") not in MATRIX  # → test_matrix_covers_every_endpoint에서도 잡힌다
    finally:
        api_router.routes.pop()


def test_inactive_user_is_rejected_everywhere(client, db, make_user):
    h = make_user(ADMIN, active=False)
    r = client.get("/api/v1/me", headers=h)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "account_disabled"
    assert client.get("/api/v1/hosts", headers=h).status_code == 403


def test_websocket_requires_viewer(client, db, fake_redis, make_user):
    from starlette.websockets import WebSocketDisconnect

    from app.models import ScanJob, Target

    t = Target(value="198.51.100.0/24", tags=[])
    db.add(t)
    db.flush()
    job = ScanJob(target_id=t.id, profile="quick", status="succeeded", progress={})
    db.add(job)
    db.commit()
    for headers, ok in ((make_user(None), False), (make_user(ADMIN), True)):
        with client.websocket_connect(f"/api/v1/ws/scans/{job.id}", headers=headers) as ws:
            if ok:
                assert ws.receive_json()["status"] == "succeeded"
            else:
                with pytest.raises(WebSocketDisconnect) as e:
                    ws.receive_json()
                assert e.value.code == 1008
