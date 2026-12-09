"""수집 결과 저장, 매핑, 자동 등록 (D-043, D-044)."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from app.aws.collector import CollectResult, Resource
from app.aws.store import apply_collection, release_account
from app.core.config import get_settings
from app.models import AuditLog, AwsAccount, AwsJob, AwsResource, AwsResourceIp, Host, ScopeRuleModel, Target

NOW = datetime(2026, 12, 1, tzinfo=UTC)
OK = {"ec2@us-east-1", "elbv2@us-east-1", "elb@us-east-1", "rds@us-east-1", "apigateway@us-east-1", "apigatewayv2@us-east-1",
      "cloudfront@global", "s3@global", "route53@global"}  # fmt: skip


@pytest.fixture
def account(db):
    a = AwsAccount(account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/asm", external_id="ext-1", regions=["us-east-1"])
    db.add(a)
    db.commit()
    return a


def job(db, account):
    j = AwsJob(account_pk=account.id, kind="collect", status="running")
    db.add(j)
    db.flush()
    return j


def inst(ip="52.0.0.10", iid="i-1", sgs=("sg-1",)):
    return Resource(
        arn=f"arn:aws:ec2:us-east-1:123456789012:instance/{iid}",
        resource_type="ec2_instance",
        region="us-east-1",
        name=iid,
        tags={"env": "prod"},
        security_groups=list(sgs),
        public=True,
        ips=[(ip, "dedicated")],
        unit="ec2@us-east-1",
    )


def alb(ip="52.0.0.80"):
    return Resource(
        arn="arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/1",
        resource_type="alb",
        region="us-east-1",
        name="web",
        public=True,
        ips=[(ip, "dynamic")],
        unit="elbv2@us-east-1",
    )


def record(ip="198.18.0.1"):
    return Resource(
        arn="arn:aws:route53:::hostedzone/Z1/recordset/x.example.com/A",
        resource_type="route53_record",
        region="global",
        name="x.example.com",
        public=True,
        ips=[(ip, "dns_record")],
        unit="route53@global",
    )


def apply(db, account, resources, ok=OK, errors=None):
    stats = apply_collection(
        db, account, job(db, account), CollectResult(resources=resources, ok=set(ok), errors=errors or {}), get_settings(), NOW
    )
    db.commit()
    return stats


def test_resources_ips_and_hosts(db, account):
    stats = apply(db, account, [inst(), alb(), record()])
    assert stats["resources"] == {"alb": 1, "ec2_instance": 1, "route53_record": 1}
    assert stats["ips"] == {"dedicated": 1, "dns_record": 1, "dynamic": 1} and stats["new_total"] == 3
    # 전용·동적 IP만 호스트가 된다 (Route53 값은 계정 소유가 아닐 수 있음)
    assert sorted(str(h) for h in db.scalars(select(Host.ip))) == ["52.0.0.10", "52.0.0.80"]
    assert len(stats["_host_ids"]) == 2


def test_missing_resource_deactivated_only_when_unit_succeeded(db, account):
    apply(db, account, [inst(), alb()])
    # elbv2 수집이 실패한 회차: ALB가 안 보여도 유지
    stats = apply(db, account, [inst()], ok=OK - {"elbv2@us-east-1"}, errors={"elbv2@us-east-1": "AccessDenied"})
    assert stats["removed_total"] == 0 and stats["resources"] == {"alb": 1, "ec2_instance": 1}
    # 성공한 회차에서 사라지면 비활성화 + IP 매핑 삭제
    stats = apply(db, account, [inst()])
    assert [r["type"] for r in stats["removed"]] == ["alb"]
    lb = db.scalar(select(AwsResource).where(AwsResource.resource_type == "alb"))
    assert not lb.active and db.scalar(select(AwsResourceIp.id).where(AwsResourceIp.resource_id == lb.id)) is None
    # 다시 나타나면 new
    assert apply(db, account, [inst(), alb()])["new_total"] == 1


def test_ip_change_is_reflected(db, account):
    apply(db, account, [alb("52.0.0.80")])
    apply(db, account, [alb("52.0.0.81")])
    assert [str(i) for i in db.scalars(select(AwsResourceIp.ip))] == ["52.0.0.81"]


def test_auto_register_dedicated_only(db, account):
    account.auto_register = True
    stats = apply(db, account, [inst(), alb(), record()])
    ar = stats["auto_register"]
    assert ar["scope_added"] == ["52.0.0.10"] and ar["targets_added"] == ["52.0.0.10"]  # ALB·Route53 IP는 등록하지 않음
    rule = db.scalar(select(ScopeRuleModel).where(ScopeRuleModel.managed_by == f"aws:{account.id}"))
    assert str(rule.cidr) == "52.0.0.10/32" and rule.type == "allow"
    t = db.scalar(select(Target).where(Target.managed_by == f"aws:{account.id}"))
    assert str(t.value) == "52.0.0.10/32" and t.label == "i-1" and t.tags == ["aws", "123456789012"]
    assert db.scalar(select(AuditLog.actor).where(AuditLog.action == "scope.create")) == "system:aws-collector"
    # 같은 결과로 다시 수집하면 아무것도 추가하지 않는다
    again = apply(db, account, [inst(), alb(), record()])["auto_register"]
    assert again["scope_added"] == [] and again["targets_added"] == []


def test_auto_register_respects_deny_and_policy(db, account):
    account.auto_register = True
    db.add(ScopeRuleModel(cidr="52.0.0.0/24", type="deny"))
    db.commit()
    ar = apply(db, account, [inst("52.0.0.10"), inst("10.0.0.5", "i-2")])["auto_register"]
    assert {(s["ip"], s["reason"]) for s in ar["skipped"]} >= {("52.0.0.10", "scope_denied")}
    assert ar["scope_added"] == []


def test_existing_manual_allow_is_reused(db, account):
    account.auto_register = True
    db.add(ScopeRuleModel(cidr="52.0.0.0/24", type="allow"))
    db.commit()
    ar = apply(db, account, [inst()])["auto_register"]
    assert ar["scope_added"] == [] and ar["targets_added"] == ["52.0.0.10"]


def test_gone_ip_releases_scope_only_when_collection_complete(db, account):
    account.auto_register = True
    apply(db, account, [inst()])
    t = db.scalar(select(Target).where(Target.managed_by.is_not(None)))
    t.schedule_enabled, t.schedule_cron = True, "0 3 * * *"
    db.commit()
    # EC2 수집 실패: 인스턴스가 안 보여도 리소스를 유지하므로 스코프도 유지
    ar = apply(db, account, [], ok=OK - {"ec2@us-east-1"}, errors={"ec2@us-east-1": "Throttling"})["auto_register"]
    assert ar["scope_removed"] == []
    # EC2 수집 성공 + IP 사라짐 → 스코프 해제, 대상은 남기고 정기 스캔 끔
    ar = apply(db, account, [])["auto_register"]
    assert ar["scope_removed"] == ["52.0.0.10"]
    assert db.scalar(select(ScopeRuleModel.id).where(ScopeRuleModel.managed_by.is_not(None))) is None
    db.refresh(t)
    assert not t.schedule_enabled and "자동 스코프 해제" in t.last_schedule_error


def test_turning_off_auto_register_releases(db, account):
    account.auto_register = True
    apply(db, account, [inst()])
    account.auto_register = False
    ar = apply(db, account, [inst()])["auto_register"]
    assert ar["scope_removed"] == ["52.0.0.10"]


def test_release_account(db, account):
    account.auto_register = True
    apply(db, account, [inst()])
    assert release_account(db, account, "admin") == ["52.0.0.10"]
    db.commit()
    assert db.scalar(select(ScopeRuleModel.id)) is None
