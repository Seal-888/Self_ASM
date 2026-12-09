"""수집 결과 저장, IP ↔ 리소스 매핑, 자동 등록 (D-043, D-044)."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.aws.collector import GLOBAL, CollectResult, Resource, unit
from app.core.config import Settings
from app.core.scope import TargetValidationError, evaluate_scope, validate_target
from app.models import AwsAccount, AwsJob, AwsResource, AwsResourceIp, Host, ScopeRuleModel, Target
from app.services.audit import audit

COLLECTOR_ACTOR = "system:aws-collector"
# 호스트 행을 만드는(스캔 결과와 연결할) IP 종류. dns_record는 계정 소유가 아닐 수 있어 기존 호스트와만 연결한다.
HOST_KINDS = ("dedicated", "dynamic")
# 전용 IP를 만드는 수집 단위. 사라진 자동 등록 IP는 이 단위가 모든 리전에서 성공했을 때만 해제한다.
DEDICATED_SERVICES = ("ec2", "elbv2")

SERVICE_OF_TYPE = {
    "ec2_instance": "ec2", "eip": "ec2", "security_group": "ec2", "elb": "elb", "alb": "elbv2", "nlb": "elbv2", "gwlb": "elbv2",
    "rds": "rds", "apigw_rest": "apigateway", "apigw_http": "apigatewayv2", "cloudfront": "cloudfront", "s3_bucket": "s3",
    "route53_record": "route53",
}  # fmt: skip
NEW_LIST_MAX = 50


def managed_tag(account: AwsAccount) -> str:
    return f"aws:{account.id}"


def resource_unit(resource_type: str, region: str) -> str:
    return unit(SERVICE_OF_TYPE.get(resource_type, resource_type), region)


def _brief(r: AwsResource | Resource) -> dict[str, Any]:
    return {"arn": r.arn, "type": r.resource_type, "name": r.name, "region": r.region}


def apply_collection(db: Session, account: AwsAccount, job: AwsJob, result: CollectResult, settings: Settings,
                     now: datetime) -> dict[str, Any]:  # fmt: skip
    existing = {r.arn: r for r in db.scalars(select(AwsResource).where(AwsResource.account_pk == account.id))}
    seen: set[str] = set()
    new: list[dict] = []
    touched_ips: set[str] = set()

    for res in result.resources:
        if res.arn in seen:
            continue
        seen.add(res.arn)
        row = existing.get(res.arn)
        if row is None:
            row = AwsResource(account_pk=account.id, arn=res.arn, first_seen=now)
            db.add(row)
            new.append(_brief(res))
        elif not row.active:
            new.append(_brief(res))  # 다시 나타남
        row.resource_type, row.region, row.name = res.resource_type, res.region, res.name
        row.tags, row.security_groups, row.public, row.details = res.tags, res.security_groups, res.public, res.details
        row.active, row.last_seen, row.last_job_id = True, now, job.id
        db.flush()
        touched_ips |= _replace_ips(db, row, res.ips, now)

    # 사라진 리소스: 그 서비스·리전 수집이 성공했거나, 리전이 계정 설정에서 빠졌을 때만 비활성화
    removed: list[dict] = []
    for arn, row in existing.items():
        if arn in seen or not row.active:
            continue
        dropped_region = row.region != GLOBAL and row.region not in account.regions
        if resource_unit(row.resource_type, row.region) in result.ok or dropped_region:
            row.active = False
            removed.append(_brief(row))
            touched_ips |= {str(ip) for ip in db.scalars(select(AwsResourceIp.ip).where(AwsResourceIp.resource_id == row.id))}
            db.execute(delete(AwsResourceIp).where(AwsResourceIp.resource_id == row.id))
    db.flush()

    host_ids = _ensure_hosts(db, account, now)
    stats: dict[str, Any] = {
        "resources": _active_counts(db, account),
        "ips": _ip_counts(db, account),
        "new": new[:NEW_LIST_MAX], "new_total": len(new),
        "removed": removed[:NEW_LIST_MAX], "removed_total": len(removed),
        "errors": dict(sorted(result.errors.items())), "ok_units": sorted(result.ok),
    }  # fmt: skip
    stats["auto_register"] = sync_auto_register(db, account, result.ok, settings)
    # 상관 분석 대상: 계정 IP와 연결된 호스트 + IP가 바뀐 호스트
    touched_hosts = set(db.scalars(select(Host.id).where(Host.ip.in_(list(touched_ips))))) if touched_ips else set()
    stats["_host_ids"] = sorted(set(host_ids) | touched_hosts)
    return stats


def _replace_ips(db: Session, row: AwsResource, ips: list[tuple[str, str]], now: datetime) -> set[str]:
    current = {
        str(ip): ipid for ipid, ip in db.execute(select(AwsResourceIp.id, AwsResourceIp.ip).where(AwsResourceIp.resource_id == row.id))
    }
    wanted = dict(ips)
    gone = [ipid for ip, ipid in current.items() if ip not in wanted]
    if gone:
        db.execute(delete(AwsResourceIp).where(AwsResourceIp.id.in_(gone)))
    for ip, kind in wanted.items():
        db.execute(
            insert(AwsResourceIp)
            .values(resource_id=row.id, ip=ip, kind=kind, first_seen=now, last_seen=now)
            .on_conflict_do_update(constraint="uq_aws_resource_ips_resource_ip", set_={"kind": kind, "last_seen": now})
        )
    return set(wanted) ^ set(current)  # 추가되거나 빠진 IP


def _ensure_hosts(db: Session, account: AwsAccount, now: datetime) -> list[int]:
    """계정 전용·동적 IP는 아직 스캔하지 않았어도 자산(hosts)으로 보이게 한다. 연결된 호스트 id를 돌려준다."""
    ips = sorted({str(ip) for ip in db.scalars(
        select(AwsResourceIp.ip).join(AwsResource).where(AwsResource.account_pk == account.id, AwsResource.active,
                                                         AwsResourceIp.kind.in_(HOST_KINDS)))})  # fmt: skip
    for ip in ips:
        db.execute(insert(Host).values(ip=ip, first_seen=now, last_seen=now).on_conflict_do_nothing(index_elements=[Host.ip]))
    all_ips = select(AwsResourceIp.ip).join(AwsResource).where(AwsResource.account_pk == account.id, AwsResource.active)
    return list(db.scalars(select(Host.id).where(Host.ip.in_(all_ips))))


def _active_counts(db: Session, account: AwsAccount) -> dict[str, int]:
    from sqlalchemy import func

    rows = db.execute(select(AwsResource.resource_type, func.count()).where(AwsResource.account_pk == account.id, AwsResource.active)
                      .group_by(AwsResource.resource_type)).all()  # fmt: skip
    return {t: n for t, n in sorted(rows)}


def _ip_counts(db: Session, account: AwsAccount) -> dict[str, int]:
    from sqlalchemy import func

    rows = db.execute(select(AwsResourceIp.kind, func.count(func.distinct(AwsResourceIp.ip))).join(AwsResource)
                      .where(AwsResource.account_pk == account.id, AwsResource.active).group_by(AwsResourceIp.kind)).all()  # fmt: skip
    return {k: n for k, n in sorted(rows)}


def dedicated_ips(db: Session, account: AwsAccount) -> list[str]:
    q = (select(AwsResourceIp.ip).join(AwsResource)
         .where(AwsResource.account_pk == account.id, AwsResource.active, AwsResourceIp.kind == "dedicated"))  # fmt: skip
    return sorted({str(ip) for ip in db.scalars(q)}, key=ipaddress.ip_address)


def sync_auto_register(db: Session, account: AwsAccount, ok_units: set[str], settings: Settings) -> dict[str, Any]:
    """전용 IP를 /32(/128) 스코프 allow와 대상으로 등록하고, 사라진 IP의 자동 스코프는 해제한다.

    해제가 중요하다: 반납한 EIP는 다른 AWS 고객에게 재할당될 수 있으므로, 남겨 두면 남의 자산을 스캔하게 된다.
    """
    from app.worker.pipeline import load_scope_rules

    tag = managed_tag(account)
    out: dict[str, Any] = {"enabled": account.auto_register, "scope_added": [], "targets_added": [], "scope_removed": [], "skipped": []}
    current = set(dedicated_ips(db, account)) if account.auto_register else set()

    managed = {str(ipaddress.ip_network(str(r.cidr)).network_address): r
               for r in db.scalars(select(ScopeRuleModel).where(ScopeRuleModel.managed_by == tag))}  # fmt: skip
    complete = all(unit(s, r) in ok_units for s in DEDICATED_SERVICES for r in account.regions)
    for ip, rule in managed.items():
        if ip in current:
            continue
        if account.auto_register and not complete:
            out["skipped"].append({"ip": ip, "reason": "수집 일부 실패로 해제를 보류"})
            continue
        db.delete(rule)
        _disable_managed_target(db, tag, ip)
        out["scope_removed"].append(ip)
        reason = "aws_ip_gone" if account.auto_register else "auto_register_off"
        audit(db, actor=COLLECTOR_ACTOR, action="scope.delete", object_type="scope_rule", object_id=rule.id,
              detail={"cidr": str(rule.cidr), "managed_by": tag, "reason": reason})  # fmt: skip
    db.flush()

    rules = load_scope_rules(db)
    for ip in sorted(current, key=ipaddress.ip_address):
        net = ipaddress.ip_network(ip)
        try:
            validate_target(net, max_ipv4_prefix=settings.scan_max_ipv4_prefix, max_ipv6_prefix=settings.scan_max_ipv6_prefix,
                            allow_private=settings.scan_allow_private)  # fmt: skip
        except TargetValidationError as e:
            out["skipped"].append({"ip": ip, "reason": e.code})
            continue
        decision = evaluate_scope(net, rules)
        if decision.code == "scope_denied":
            out["skipped"].append({"ip": ip, "reason": "scope_denied"})  # 사람이 만든 deny가 우선
            continue
        if ip not in managed and not decision.allowed:
            rule = ScopeRuleModel(cidr=str(net), type="allow", managed_by=tag, created_by=COLLECTOR_ACTOR,
                                  description=f"AWS {account.account_id} 자동 등록")  # fmt: skip
            db.add(rule)
            db.flush()
            out["scope_added"].append(ip)
            audit(db, actor=COLLECTOR_ACTOR, action="scope.create", object_type="scope_rule", object_id=rule.id,
                  detail={"cidr": str(net), "type": "allow", "managed_by": tag})  # fmt: skip
        if not db.scalar(select(Target.id).where(Target.value == str(net))):
            names = db.scalars(select(AwsResource.name).join(AwsResourceIp)
                               .where(AwsResourceIp.ip == ip, AwsResource.account_pk == account.id, AwsResource.active)).all()  # fmt: skip
            t = Target(value=str(net), label=(names[0] if names else None), tags=["aws", account.account_id],
                       managed_by=tag, created_by=COLLECTOR_ACTOR)  # fmt: skip
            db.add(t)
            db.flush()
            out["targets_added"].append(ip)
            audit(db, actor=COLLECTOR_ACTOR, action="target.create", object_type="target", object_id=t.id,
                  detail={"value": str(net), "managed_by": tag})  # fmt: skip
    return out


def _disable_managed_target(db: Session, tag: str, ip: str) -> None:
    """대상은 스캔 이력 때문에 지우지 않고 정기 스캔만 끈다. 스코프가 없으므로 새 스캔은 어차피 거부된다."""
    net = str(ipaddress.ip_network(ip))
    note = "AWS 수집에서 사라진 IP: 자동 스코프 해제"
    db.execute(update(Target).where(Target.value == net, Target.managed_by == tag)
               .values(schedule_enabled=False, next_run_at=None, last_schedule_error=note))  # fmt: skip


def release_account(db: Session, account: AwsAccount, actor: str) -> list[str]:
    """계정 삭제 시 자동 등록한 스코프를 모두 해제한다."""
    tag = managed_tag(account)
    removed = []
    for rule in db.scalars(select(ScopeRuleModel).where(ScopeRuleModel.managed_by == tag)).all():
        ip = str(ipaddress.ip_network(str(rule.cidr)).network_address)
        _disable_managed_target(db, tag, ip)
        db.delete(rule)
        removed.append(ip)
        audit(db, actor=actor, action="scope.delete", object_type="scope_rule", object_id=rule.id,
              detail={"cidr": str(rule.cidr), "managed_by": tag, "reason": "account_deleted"})  # fmt: skip
    return removed
