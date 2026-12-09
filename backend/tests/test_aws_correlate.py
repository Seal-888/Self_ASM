"""SG ↔ 스캔 상관 분석 (D-045)."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from app.aws.correlate import correlate
from app.models import AwsAccount, AwsResource, AwsResourceIp, Finding, Host, Service

NOW = datetime(2026, 12, 1, tzinfo=UTC)


def rule(port_from, port_to, cidr="0.0.0.0/0", proto="tcp"):
    world = cidr in ("0.0.0.0/0", "::/0")
    return {"protocol": proto, "from_port": port_from, "to_port": port_to, "sources": [cidr], "world": world}


@pytest.fixture
def env(db):
    acct = AwsAccount(account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/a", external_id="ext-1", regions=["us-east-1"])
    db.add(acct)
    db.flush()
    sg = AwsResource(
        account_pk=acct.id, arn="arn:aws:ec2:us-east-1:123456789012:security-group/sg-1", resource_type="security_group",
        region="us-east-1", name="sg-1", public=True,
        details={"ingress": [rule(6379, 6379), rule(22, 22), rule(443, 443), rule(8000, 9000), rule(3306, 3306, "10.0.0.0/8")]},
    )  # fmt: skip
    inst = AwsResource(account_pk=acct.id, arn="arn:aws:ec2:us-east-1:123456789012:instance/i-1", resource_type="ec2_instance",
                       region="us-east-1", name="i-1", security_groups=["sg-1"], public=True)  # fmt: skip
    db.add_all([sg, inst])
    db.flush()
    db.add(AwsResourceIp(resource_id=inst.id, ip="52.0.0.10", kind="dedicated"))
    host = Host(ip="52.0.0.10")
    other = Host(ip="52.0.0.99")  # AWS와 연결 안 된 호스트
    db.add_all([host, other])
    db.flush()
    for h, port, state in [(host, 6379, "open"), (host, 443, "open"), (host, 22, "closed"), (host, 8080, "open"), (other, 6379, "open")]:
        db.add(Service(host_id=h.id, port=port, protocol="tcp", state=state))
    tls = Finding(host_id=host.id, port=443, source="tlsx", rule_id="weak-tls-version", title="weak tls", severity="medium",
                  fingerprint="tls-1", evidence={"versions": ["tls10"]})  # fmt: skip
    db.add(tls)
    db.commit()
    return {"db": db, "host": host, "other": other, "sg": sg, "tls": tls}


def aws_findings(db, status="open"):
    rows = db.scalars(select(Finding).where(Finding.source == "aws", Finding.status == status)).all()
    return {(f.rule_id, f.port): f for f in rows}


def test_confirmed_potential_wide_and_bump(env):
    db = env["db"]
    affected = correlate(db, None, NOW)
    db.commit()
    assert env["host"].id in affected and env["other"].id not in affected
    f = aws_findings(db)
    assert set(f) == {
        ("aws-sg-exposure-confirmed", 6379), ("aws-sg-exposure-confirmed", 443),
        ("aws-sg-exposure-potential", 22), ("aws-sg-wide-open", None),
        ("aws-sg-exposure-confirmed", 8080),  # 넓은 규칙 안에서 스캔으로 열린 것이 확인된 포트
    }  # fmt: skip
    assert f[("aws-sg-exposure-confirmed", 6379)].severity == "high"  # 민감 포트
    assert f[("aws-sg-exposure-confirmed", 443)].severity == "info"  # 웹 포트
    pot = f[("aws-sg-exposure-potential", 22)]
    assert pot.severity == "low" and pot.evidence["scan_state"] == "closed" and pot.evidence["rules"][0]["sg"] == "sg-1"
    assert f[("aws-sg-wide-open", None)].evidence["open_in_range"] == [8080]  # 8080은 넓은 규칙 안에서 열림
    db.refresh(env["tls"])
    assert env["tls"].severity == "high" and env["tls"].evidence["aws_exposure"]["original_severity"] == "medium"
    assert env["tls"].evidence["versions"] == ["tls10"]
    assert db.scalar(select(Finding.id).where(Finding.host_id == env["other"].id)) is None


def test_idempotent(env):
    db = env["db"]
    correlate(db, None, NOW)
    correlate(db, [env["host"].id], NOW)
    db.commit()
    db.refresh(env["tls"])
    assert env["tls"].severity == "high"  # 두 번 올리지 않는다
    assert len(aws_findings(db)) == 5


def test_sg_change_resolves_and_restores(env):
    db = env["db"]
    correlate(db, None, NOW)
    db.commit()
    env["sg"].details = {"ingress": [rule(6379, 6379)]}
    db.commit()
    correlate(db, [env["host"].id], NOW)
    db.commit()
    assert set(aws_findings(db)) == {("aws-sg-exposure-confirmed", 6379)}
    fixed = aws_findings(db, "fixed")
    assert ("aws-sg-exposure-confirmed", 443) in fixed and "자동 해결" in fixed[("aws-sg-exposure-confirmed", 443)].status_note
    db.refresh(env["tls"])
    assert env["tls"].severity == "medium" and "aws_exposure" not in env["tls"].evidence


def test_resource_gone_full_run_cleans_up(env):
    db = env["db"]
    correlate(db, None, NOW)
    db.commit()
    for r in db.scalars(select(AwsResource)):
        r.active = False
    db.commit()
    correlate(db, None, NOW)  # 전체 실행도 이전에 AWS finding이 있던 호스트를 정리한다
    db.commit()
    assert aws_findings(db) == {}
    db.refresh(env["tls"])
    assert env["tls"].severity == "medium"


def test_scan_opening_port_turns_potential_into_confirmed(env):
    db = env["db"]
    correlate(db, None, NOW)
    db.commit()
    svc = db.scalar(select(Service).where(Service.port == 22))
    svc.state = "open"
    db.commit()
    correlate(db, [env["host"].id], NOW)
    db.commit()
    f = aws_findings(db)
    assert ("aws-sg-exposure-confirmed", 22) in f and ("aws-sg-exposure-potential", 22) not in f
