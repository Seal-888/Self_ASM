"""스코프/대상 API. 특히 '스코프 밖 IP는 거부된다'를 API 수준에서 보여준다."""

from sqlalchemy import select

from app.models import AuditLog


def add_scope(api, cidr, type_="allow"):
    r = api.post("/api/v1/scope", json={"cidr": cidr, "type": type_, "description": "test"})
    assert r.status_code == 201, r.text
    return r.json()


def test_scope_crud_and_audit(api, db):
    rule = add_scope(api, "52.95.110.0/24")
    assert rule["cidr"] == "52.95.110.0/24" and rule["created_by"] == "break-glass"
    assert [r["id"] for r in api.get("/api/v1/scope").json()] == [rule["id"]]
    assert api.post("/api/v1/scope", json={"cidr": "52.95.110.0/24", "type": "allow"}).status_code == 409
    assert api.delete(f"/api/v1/scope/{rule['id']}").status_code == 204
    assert api.delete(f"/api/v1/scope/{rule['id']}").status_code == 404
    actions = db.scalars(select(AuditLog.action).where(AuditLog.action != "auth.break_glass").order_by(AuditLog.id)).all()
    assert actions == ["scope.create", "scope.delete"]


def test_scope_rejects_overly_broad_allow(api):
    r = api.post("/api/v1/scope", json={"cidr": "0.0.0.0/0", "type": "allow"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "scope_too_broad"
    # deny는 넓어도 된다
    assert api.post("/api/v1/scope", json={"cidr": "0.0.0.0/0", "type": "deny"}).status_code == 201


def test_target_inside_scope_created(api):
    add_scope(api, "52.95.110.0/24")
    r = api.post("/api/v1/targets", json={"value": "52.95.110.0/28", "label": "prod-web", "tags": ["prod", "web", "prod"]})
    assert r.status_code == 201, r.text
    assert r.json()["value"] == "52.95.110.0/28" and r.json()["tags"] == ["prod", "web"]
    single = api.post("/api/v1/targets", json={"value": "52.95.110.77"})
    assert single.json()["value"] == "52.95.110.77/32"
    assert api.post("/api/v1/targets", json={"value": "52.95.110.77/32"}).status_code == 409
    assert api.get("/api/v1/targets").json()["total"] == 2


def test_target_outside_scope_rejected_with_reason(api):
    add_scope(api, "52.95.110.0/24")
    r = api.post("/api/v1/targets", json={"value": "8.8.8.8"})
    assert r.status_code == 422
    assert r.json()["detail"] == {
        "code": "scope_not_allowed",
        "message": "8.8.8.8/32이(가) 허용 스코프 밖에 있거나 일부만 포함됩니다.",
    }


def test_target_partially_outside_scope_rejected(api):
    add_scope(api, "52.95.110.0/24")
    r = api.post("/api/v1/targets", json={"value": "52.95.110.0/23"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "scope_not_allowed"


def test_deny_rule_beats_allow(api):
    add_scope(api, "52.95.0.0/16")
    add_scope(api, "52.95.200.0/24", "deny")
    r = api.post("/api/v1/targets", json={"value": "52.95.200.10"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "scope_denied"


def test_target_validation_codes(api):
    add_scope(api, "10.0.0.0/8")  # 사설 대역을 allow 해도 정책이 먼저 막는다
    cases = {
        "nope": "invalid_format",
        "1.2.3.4; id": "invalid_format",
        "52.95.110.5/24": "host_bits_set",
        "52.95.104.0/21": "range_too_large",
        "10.0.0.1": "non_public_range",
        "169.254.169.254": "non_public_range",
    }
    for value, code in cases.items():
        r = api.post("/api/v1/targets", json={"value": value})
        assert r.status_code == 422, value
        assert r.json()["detail"]["code"] == code, (value, r.json())


def test_invalid_tags_rejected(api):
    add_scope(api, "52.95.110.0/24")
    r = api.post("/api/v1/targets", json={"value": "52.95.110.1", "tags": ["ok", "bad tag!"]})
    assert r.status_code == 422


def test_private_target_allowed_when_configured(api, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setenv("SCAN_ALLOW_PRIVATE", "true")
    get_settings.cache_clear()
    add_scope(api, "172.30.0.0/24")
    assert api.post("/api/v1/targets", json={"value": "172.30.0.8/29"}).status_code == 201
