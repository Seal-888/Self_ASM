"""AWS 공개 자산 수집 (D-042). 읽기 전용 API만 호출한다 (docs/aws-iam-policy.json).

수집 단위는 (서비스, 리전)이다. 한 단위가 실패해도 나머지는 계속 수집하고, 성공한 단위 목록(ok)을 함께 돌려준다.
저장 단계는 성공한 단위 안에서만 "사라진 리소스"를 비활성화한다 (권한 오류로 전부 사라진 것처럼 보이지 않게).
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from typing import Any

from app.aws.session import boto_config, describe_error

log = logging.getLogger(__name__)

GLOBAL = "global"
WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"

Resolver = Callable[[str], list[str]]


@dataclass
class Resource:
    arn: str
    resource_type: str
    region: str
    name: str | None = None
    tags: dict[str, str] = field(default_factory=dict)
    security_groups: list[str] = field(default_factory=list)
    public: bool = False
    details: dict[str, Any] = field(default_factory=dict)
    ips: list[tuple[str, str]] = field(default_factory=list)  # (ip, kind)
    unit: str = ""  # 수집 단위 "ec2@us-east-1"


@dataclass
class CollectResult:
    resources: list[Resource] = field(default_factory=list)
    ok: set[str] = field(default_factory=set)
    errors: dict[str, str] = field(default_factory=dict)


def unit(service: str, region: str) -> str:
    return f"{service}@{region}"


# ── 공통 도우미 ──────────────────────────────────────────────────
def _tags(items: Iterable[dict] | None) -> dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in items or [] if "Key" in t}


def _public_ip(v: str | None, allow_private: bool) -> str | None:
    if not v:
        return None
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return None
    return str(ip) if (ip.is_global or allow_private) else None


def dns_resolver(timeout_s: float) -> Resolver:
    """getaddrinfo에는 타임아웃이 없으므로 스레드에서 돌리고 기다리는 시간을 제한한다."""
    pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="aws-dns")

    def resolve(name: str) -> list[str]:
        fut = pool.submit(socket.getaddrinfo, name.rstrip("."), None, proto=socket.IPPROTO_TCP)
        try:
            infos = fut.result(timeout=timeout_s)
        except (FutureTimeout, OSError):
            return []
        return sorted({info[4][0] for info in infos})

    return resolve


def _resolve_public(resolver: Resolver, name: str | None, allow_private: bool) -> list[str]:
    if not name:
        return []
    return [ip for ip in (_public_ip(v, allow_private) for v in resolver(name)) if ip]


def normalize_ingress(permissions: list[dict]) -> list[dict]:
    """SG 인바운드 규칙을 비교하기 쉬운 형태로. world = 0.0.0.0/0 또는 ::/0에 열림."""
    rules = []
    for p in permissions or []:
        proto = str(p.get("IpProtocol", "-1"))
        proto = {"6": "tcp", "17": "udp", "1": "icmp"}.get(proto, proto)
        frm, to = p.get("FromPort"), p.get("ToPort")
        if proto == "-1":
            frm, to = 0, 65535
        sources = [r["CidrIp"] for r in p.get("IpRanges", []) if "CidrIp" in r]
        sources += [r["CidrIpv6"] for r in p.get("Ipv6Ranges", []) if "CidrIpv6" in r]
        sources += [f"pl:{r['PrefixListId']}" for r in p.get("PrefixListIds", []) if "PrefixListId" in r]
        sources += [f"sg:{g['GroupId']}" for g in p.get("UserIdGroupPairs", []) if "GroupId" in g]
        rules.append({
            "protocol": proto, "from_port": frm, "to_port": to, "sources": sources,
            "world": any(s in (WORLD_V4, WORLD_V6) for s in sources),
        })  # fmt: skip
    return rules


# ── 리전 서비스 ──────────────────────────────────────────────────
def collect_ec2(session, region: str, account: str, cfg, resolver: Resolver, allow_private: bool) -> list[Resource]:
    ec2 = session.client("ec2", region_name=region, config=cfg)
    out: list[Resource] = []
    u = unit("ec2", region)

    for page in ec2.get_paginator("describe_security_groups").paginate():
        for g in page["SecurityGroups"]:
            ingress = normalize_ingress(g.get("IpPermissions", []))
            out.append(Resource(
                arn=f"arn:aws:ec2:{region}:{account}:security-group/{g['GroupId']}", resource_type="security_group",
                region=region, name=g["GroupId"], tags=_tags(g.get("Tags")), public=any(r["world"] for r in ingress),
                details={"group_name": g.get("GroupName"), "vpc_id": g.get("VpcId"), "ingress": ingress}, unit=u,
            ))  # fmt: skip

    eni_groups: dict[str, list[str]] = {}
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
    ):
        for r in page["Reservations"]:
            for i in r["Instances"]:
                sgs = [g["GroupId"] for g in i.get("SecurityGroups", [])]
                for ni in i.get("NetworkInterfaces", []):
                    eni_groups[ni["NetworkInterfaceId"]] = [g["GroupId"] for g in ni.get("Groups", [])]
                ips = []
                if ip := _public_ip(i.get("PublicIpAddress"), allow_private):
                    ips.append((ip, "dedicated"))
                for ni in i.get("NetworkInterfaces", []):
                    for v6 in ni.get("Ipv6Addresses", []):
                        if ip6 := _public_ip(v6.get("Ipv6Address"), allow_private):
                            ips.append((ip6, "dedicated"))
                if not ips:
                    continue  # 공인 주소가 없는 인스턴스는 외부 공격표면이 아니다
                tags = _tags(i.get("Tags"))
                out.append(Resource(
                    arn=f"arn:aws:ec2:{region}:{account}:instance/{i['InstanceId']}", resource_type="ec2_instance",
                    region=region, name=tags.get("Name") or i["InstanceId"], tags=tags, security_groups=sgs, public=True,
                    details={"instance_id": i["InstanceId"], "state": i.get("State", {}).get("Name"),
                             "instance_type": i.get("InstanceType"), "public_dns": i.get("PublicDnsName") or None,
                             "vpc_id": i.get("VpcId")},
                    ips=sorted(set(ips)), unit=u,
                ))  # fmt: skip

    addresses = ec2.describe_addresses().get("Addresses", [])
    missing = [a["NetworkInterfaceId"] for a in addresses if a.get("NetworkInterfaceId") and a["NetworkInterfaceId"] not in eni_groups]
    for i in range(0, len(missing), 200):
        for ni in ec2.describe_network_interfaces(NetworkInterfaceIds=missing[i : i + 200]).get("NetworkInterfaces", []):
            eni_groups[ni["NetworkInterfaceId"]] = [g["GroupId"] for g in ni.get("Groups", [])]
    for a in addresses:
        ip = _public_ip(a.get("PublicIp"), allow_private)
        if not ip:
            continue
        alloc = a.get("AllocationId") or a["PublicIp"]
        tags = _tags(a.get("Tags"))
        out.append(Resource(
            arn=f"arn:aws:ec2:{region}:{account}:elastic-ip/{alloc}", resource_type="eip", region=region,
            name=tags.get("Name") or a["PublicIp"], tags=tags, security_groups=eni_groups.get(a.get("NetworkInterfaceId", ""), []),
            public=True, details={"allocation_id": a.get("AllocationId"), "instance_id": a.get("InstanceId"),
                                  "network_interface_id": a.get("NetworkInterfaceId"), "associated": bool(a.get("AssociationId"))},
            ips=[(ip, "dedicated")], unit=u,
        ))  # fmt: skip
    return out


def _batched(items: list, n: int):
    for i in range(0, len(items), n):
        yield items[i : i + n]


def collect_elb(session, region: str, account: str, cfg, resolver: Resolver, allow_private: bool) -> list[Resource]:
    elb = session.client("elb", region_name=region, config=cfg)
    lbs = [lb for page in elb.get_paginator("describe_load_balancers").paginate() for lb in page["LoadBalancerDescriptions"]
           if lb.get("Scheme") == "internet-facing"]  # fmt: skip
    tags: dict[str, dict] = {}
    for batch in _batched([lb["LoadBalancerName"] for lb in lbs], 20):
        for d in elb.describe_tags(LoadBalancerNames=batch).get("TagDescriptions", []):
            tags[d["LoadBalancerName"]] = _tags(d.get("Tags"))
    return [
        Resource(
            arn=f"arn:aws:elasticloadbalancing:{region}:{account}:loadbalancer/{lb['LoadBalancerName']}",
            resource_type="elb",
            region=region,
            name=lb["LoadBalancerName"],
            tags=tags.get(lb["LoadBalancerName"], {}),
            security_groups=lb.get("SecurityGroups", []),
            public=True,
            details={
                "dns_name": lb.get("DNSName"),
                "listeners": [
                    f"{x['Listener']['Protocol']}:{x['Listener']['LoadBalancerPort']}" for x in lb.get("ListenerDescriptions", [])
                ],
            },
            ips=[(ip, "dynamic") for ip in _resolve_public(resolver, lb.get("DNSName"), allow_private)],
            unit=unit("elb", region),
        )  # fmt: skip
        for lb in lbs
    ]


ELBV2_TYPE = {"application": "alb", "network": "nlb", "gateway": "gwlb"}


def collect_elbv2(session, region: str, account: str, cfg, resolver: Resolver, allow_private: bool) -> list[Resource]:
    elb = session.client("elbv2", region_name=region, config=cfg)
    lbs = [lb for page in elb.get_paginator("describe_load_balancers").paginate() for lb in page["LoadBalancers"]
           if lb.get("Scheme") == "internet-facing"]  # fmt: skip
    tags: dict[str, dict] = {}
    for batch in _batched([lb["LoadBalancerArn"] for lb in lbs], 20):
        for d in elb.describe_tags(ResourceArns=batch).get("TagDescriptions", []):
            tags[d["ResourceArn"]] = _tags(d.get("Tags"))
    out = []
    for lb in lbs:
        # NLB에 EIP를 붙였으면 고정 전용 IP. 아니면 DNS가 가리키는 IP(바뀔 수 있음)
        fixed = [_public_ip(a.get("IpAddress"), allow_private) for az in lb.get("AvailabilityZones", [])
                 for a in az.get("LoadBalancerAddresses", []) if a.get("AllocationId")]  # fmt: skip
        ips = [(ip, "dedicated") for ip in fixed if ip]
        fixed_set = {ip for ip, _ in ips}
        ips += [(ip, "dynamic") for ip in _resolve_public(resolver, lb.get("DNSName"), allow_private) if ip not in fixed_set]
        out.append(Resource(
            arn=lb["LoadBalancerArn"], resource_type=ELBV2_TYPE.get(lb.get("Type", ""), "alb"), region=region,
            name=lb.get("LoadBalancerName"), tags=tags.get(lb["LoadBalancerArn"], {}), security_groups=lb.get("SecurityGroups", []),
            public=True, details={"dns_name": lb.get("DNSName"), "type": lb.get("Type")}, ips=sorted(set(ips)), unit=unit("elbv2", region),
        ))  # fmt: skip
    return out


def collect_rds(session, region: str, account: str, cfg, resolver: Resolver, allow_private: bool) -> list[Resource]:
    rds = session.client("rds", region_name=region, config=cfg)
    out = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page["DBInstances"]:
            if not db.get("PubliclyAccessible"):
                continue
            ep = db.get("Endpoint") or {}
            out.append(Resource(
                arn=db["DBInstanceArn"], resource_type="rds", region=region, name=db["DBInstanceIdentifier"],
                tags=_tags(db.get("TagList")), security_groups=[g["VpcSecurityGroupId"] for g in db.get("VpcSecurityGroups", [])],
                public=True, details={"engine": db.get("Engine"), "engine_version": db.get("EngineVersion"),
                                      "endpoint": ep.get("Address"), "port": ep.get("Port"), "status": db.get("DBInstanceStatus")},
                ips=[(ip, "dynamic") for ip in _resolve_public(resolver, ep.get("Address"), allow_private)], unit=unit("rds", region),
            ))  # fmt: skip
    return out


def collect_apigateway(session, region: str, account: str, cfg, resolver: Resolver, allow_private: bool) -> list[Resource]:
    """API Gateway 엔드포인트는 AWS가 여러 고객과 공유하는 IP를 쓰므로 IP를 매핑하지 않는다 (D-042)."""
    out = []
    gw = session.client("apigateway", region_name=region, config=cfg)
    for page in gw.get_paginator("get_rest_apis").paginate():
        for api in page["items"]:
            types = (api.get("endpointConfiguration") or {}).get("types", [])
            out.append(Resource(
                arn=f"arn:aws:apigateway:{region}::/restapis/{api['id']}", resource_type="apigw_rest", region=region,
                name=api.get("name"), tags=api.get("tags", {}) or {}, public="PRIVATE" not in types,
                details={"endpoint": f"https://{api['id']}.execute-api.{region}.amazonaws.com", "endpoint_types": types,
                         "execute_api_disabled": api.get("disableExecuteApiEndpoint", False)},
                unit=unit("apigateway", region),
            ))  # fmt: skip
    v2 = session.client("apigatewayv2", region_name=region, config=cfg)
    token = None
    while True:
        resp = v2.get_apis(**({"NextToken": token} if token else {}))
        for api in resp.get("Items", []):
            out.append(Resource(
                arn=f"arn:aws:apigateway:{region}::/apis/{api['ApiId']}", resource_type="apigw_http", region=region,
                name=api.get("Name"), tags=api.get("Tags", {}) or {}, public=not api.get("DisableExecuteApiEndpoint", False),
                details={"endpoint": api.get("ApiEndpoint"), "protocol": api.get("ProtocolType")}, unit=unit("apigatewayv2", region),
            ))  # fmt: skip
        token = resp.get("NextToken")
        if not token:
            break
    return out


# ── 글로벌 서비스 ────────────────────────────────────────────────
def collect_cloudfront(session, account: str, cfg) -> list[Resource]:
    cf = session.client("cloudfront", region_name="us-east-1", config=cfg)
    out = []
    for page in cf.get_paginator("list_distributions").paginate():
        for d in (page.get("DistributionList") or {}).get("Items", []) or []:
            tags = _tags(cf.list_tags_for_resource(Resource=d["ARN"]).get("Tags", {}).get("Items"))
            out.append(Resource(
                arn=d["ARN"], resource_type="cloudfront", region=GLOBAL, name=d.get("DomainName"), tags=tags, public=d.get("Enabled", True),
                details={"domain_name": d.get("DomainName"), "aliases": (d.get("Aliases") or {}).get("Items", []) or [],
                         "origins": [o.get("DomainName") for o in (d.get("Origins") or {}).get("Items", [])], "enabled": d.get("Enabled")},
                unit=unit("cloudfront", GLOBAL),
            ))  # fmt: skip
    return out


def _s3_error_code(e: Exception) -> str | None:
    from botocore.exceptions import ClientError

    return e.response.get("Error", {}).get("Code") if isinstance(e, ClientError) else None


def collect_s3(session, account: str, cfg) -> list[Resource]:
    """버킷 정책 공개 여부(GetBucketPolicyStatus)와 퍼블릭 액세스 차단 설정. 개별 버킷 오류는 details에 남긴다."""
    s3 = session.client("s3", region_name="us-east-1", config=cfg)
    account_block: dict | None = None
    try:
        account_block = session.client("s3control", region_name="us-east-1", config=cfg).get_public_access_block(AccountId=account)[
            "PublicAccessBlockConfiguration"]  # fmt: skip
    except Exception as e:  # noqa: BLE001 - 설정이 없으면 NoSuchPublicAccessBlockConfiguration
        if _s3_error_code(e) not in ("NoSuchPublicAccessBlockConfiguration",):
            log.info("s3 account public access block: %s", describe_error(e))
    out = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        details: dict[str, Any] = {"errors": {}}
        try:
            details["region"] = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
        except Exception as e:  # noqa: BLE001
            details["errors"]["location"] = describe_error(e)
        try:
            details["policy_public"] = bool(s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"])
        except Exception as e:  # noqa: BLE001
            if _s3_error_code(e) == "NoSuchBucketPolicy":
                details["policy_public"] = False
            else:
                details["errors"]["policy_status"] = describe_error(e)
        try:
            details["public_access_block"] = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except Exception as e:  # noqa: BLE001
            if _s3_error_code(e) != "NoSuchPublicAccessBlockConfiguration":
                details["errors"]["public_access_block"] = describe_error(e)
            details["public_access_block"] = None
        tags: dict[str, str] = {}
        try:
            tags = _tags(s3.get_bucket_tagging(Bucket=name).get("TagSet"))
        except Exception as e:  # noqa: BLE001
            if _s3_error_code(e) != "NoSuchTagSet":
                details["errors"]["tags"] = describe_error(e)
        details["account_public_access_block"] = account_block
        if not details["errors"]:
            details.pop("errors")
        out.append(Resource(arn=f"arn:aws:s3:::{name}", resource_type="s3_bucket", region=GLOBAL, name=name, tags=tags,
                            public=bool(details.get("policy_public")), details=details, unit=unit("s3", GLOBAL)))  # fmt: skip
    return out


def collect_route53(session, account: str, cfg, allow_private: bool) -> list[Resource]:
    r53 = session.client("route53", region_name="us-east-1", config=cfg)
    out = []
    for page in r53.get_paginator("list_hosted_zones").paginate():
        for z in page["HostedZones"]:
            if (z.get("Config") or {}).get("PrivateZone"):
                continue
            zid = z["Id"].split("/")[-1]
            for rpage in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zid):
                for rr in rpage["ResourceRecordSets"]:
                    rtype = rr["Type"]
                    if rtype not in ("A", "AAAA", "CNAME"):
                        continue
                    name = rr["Name"].rstrip(".")
                    values = [v["Value"] for v in rr.get("ResourceRecords", [])]
                    alias = (rr.get("AliasTarget") or {}).get("DNSName", "").rstrip(".") or None
                    ident = rr.get("SetIdentifier")
                    arn = f"arn:aws:route53:::hostedzone/{zid}/recordset/{name}/{rtype}" + (f"/{ident}" if ident else "")
                    ips = [(ip, "dns_record") for ip in (_public_ip(v, allow_private) for v in values) if ip] if rtype != "CNAME" else []
                    out.append(Resource(
                        arn=arn, resource_type="route53_record", region=GLOBAL, name=name, public=True,
                        details={"zone": z["Name"].rstrip("."), "zone_id": zid, "type": rtype, "values": values, "alias_target": alias,
                                 "ttl": rr.get("TTL")},
                        ips=ips, unit=unit("route53", GLOBAL),
                    ))  # fmt: skip
    return out


REGIONAL = {
    "ec2": collect_ec2,
    "elb": collect_elb,
    "elbv2": collect_elbv2,
    "rds": collect_rds,
    "apigateway": collect_apigateway,
}


def collect_account(session, account_id: str, regions: list[str], *, resolver: Resolver, allow_private: bool = False,
                    timeout_s: int = 30, progress: Callable[[str], None] | None = None) -> CollectResult:  # fmt: skip
    cfg = boto_config(timeout_s)
    result = CollectResult()

    def run(u: str, fn: Callable[[], list[Resource]]) -> None:
        if progress:
            progress(u)
        try:
            found = fn()
        except Exception as e:  # noqa: BLE001 - 단위별 격리 (권한 없음, 리전 비활성 등)
            result.errors[u] = describe_error(e)
            log.warning("aws collect %s failed: %s", u, result.errors[u])
            return
        result.resources.extend(found)
        result.ok.add(u)
        if u == unit("apigateway", u.split("@")[1]):
            result.ok.add(unit("apigatewayv2", u.split("@")[1]))

    for region in regions:
        for service, fn in REGIONAL.items():
            run(unit(service, region), lambda fn=fn, region=region: fn(session, region, account_id, cfg, resolver, allow_private))
    run(unit("cloudfront", GLOBAL), lambda: collect_cloudfront(session, account_id, cfg))
    run(unit("s3", GLOBAL), lambda: collect_s3(session, account_id, cfg))
    run(unit("route53", GLOBAL), lambda: collect_route53(session, account_id, cfg, allow_private))
    return result
