"""수집기 단위 테스트 (moto). 실제 AWS 호출 없음."""

import boto3
import pytest
from moto import mock_aws

from app.aws.collector import collect_account, normalize_ingress
from app.aws.session import AwsInputError, assume_role, caller_account, validate_account

ACCOUNT = "123456789012"
REGION = "us-east-1"


@pytest.fixture
def aws(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    with mock_aws():
        yield boto3.Session(region_name=REGION)


def fake_dns(table):
    return lambda name: table.get(name.rstrip("."), [])


def seed(s):
    ec2 = s.client("ec2")
    sg = ec2.create_security_group(GroupName="web", Description="web")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "198.51.100.0/24"}]},
    ])  # fmt: skip
    inst = ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, SecurityGroupIds=[sg],
                             TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-1"}]}])  # fmt: skip
    iid = inst["Instances"][0]["InstanceId"]
    eip = ec2.allocate_address(Domain="vpc", Address="52.0.0.10")
    ec2.associate_address(AllocationId=eip["AllocationId"], InstanceId=iid)
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    subnets = [x["SubnetId"] for x in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"]][:2]
    elb = s.client("elbv2")
    elb.create_load_balancer(Name="pub-alb", Subnets=subnets, SecurityGroups=[sg], Scheme="internet-facing", Type="application",
                             Tags=[{"Key": "env", "Value": "prod"}])  # fmt: skip
    elb.create_load_balancer(Name="int-alb", Subnets=subnets, Scheme="internal", Type="application")
    rds = s.client("rds")
    rds.create_db_instance(DBInstanceIdentifier="pubdb", DBInstanceClass="db.t3.micro", Engine="postgres", MasterUsername="u",
                           MasterUserPassword="password123", PubliclyAccessible=True, VpcSecurityGroupIds=[sg])  # fmt: skip
    rds.create_db_instance(DBInstanceIdentifier="privdb", DBInstanceClass="db.t3.micro", Engine="postgres", MasterUsername="u",
                           MasterUserPassword="password123", PubliclyAccessible=False)  # fmt: skip
    s3 = s.client("s3")
    s3.create_bucket(Bucket="public-assets")
    s3.put_bucket_policy(Bucket="public-assets", Policy='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",'
                         '"Action":"s3:GetObject","Resource":"arn:aws:s3:::public-assets/*"}]}')  # fmt: skip
    s3.create_bucket(Bucket="private-logs")
    r53 = s.client("route53")
    zid = r53.create_hosted_zone(Name="example.com", CallerReference="1")["HostedZone"]["Id"]
    r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": {"Name": "www.example.com", "Type": "A", "TTL": 60,
                                                   "ResourceRecords": [{"Value": eip["PublicIp"]}]}},
        {"Action": "CREATE", "ResourceRecordSet": {"Name": "intra.example.com", "Type": "A", "TTL": 60,
                                                   "ResourceRecords": [{"Value": "10.0.0.5"}]}},
    ]})  # fmt: skip
    s.client("apigateway").create_rest_api(name="orders", endpointConfiguration={"types": ["REGIONAL"]})
    return {"sg": sg, "instance": iid, "eip": eip["PublicIp"], "alloc": eip["AllocationId"]}


def test_collect_account_inventory(aws):
    ids = seed(aws)
    dns = {}
    for lb in aws.client("elbv2").describe_load_balancers()["LoadBalancers"]:
        dns[lb["DNSName"]] = ["52.0.0.80"]
    for db in aws.client("rds").describe_db_instances()["DBInstances"]:
        dns[db["Endpoint"]["Address"]] = ["52.0.0.90", "10.1.2.3"]  # 사설 주소는 버린다
    res = collect_account(aws, ACCOUNT, [REGION], resolver=fake_dns(dns))
    assert not res.errors, res.errors
    assert {"ec2@us-east-1", "elbv2@us-east-1", "rds@us-east-1", "s3@global", "route53@global", "cloudfront@global"} <= res.ok
    by = {}
    for r in res.resources:
        by.setdefault(r.resource_type, []).append(r)

    inst = by["ec2_instance"][0]
    assert inst.name == "web-1" and inst.security_groups == [ids["sg"]] and (ids["eip"], "dedicated") in inst.ips
    eip = by["eip"][0]
    assert eip.ips == [(ids["eip"], "dedicated")] and eip.security_groups == [ids["sg"]] and eip.details["instance_id"] == ids["instance"]
    sg = next(r for r in by["security_group"] if r.name == ids["sg"])
    assert sg.public and {(x["from_port"], x["world"]) for x in sg.details["ingress"]} == {(443, True), (22, False)}

    assert [r.name for r in by["alb"]] == ["pub-alb"]  # internal 제외
    assert by["alb"][0].tags == {"env": "prod"} and by["alb"][0].ips == [("52.0.0.80", "dynamic")]
    assert [r.name for r in by["rds"]] == ["pubdb"] and by["rds"][0].ips == [("52.0.0.90", "dynamic")]

    buckets = {r.name: r for r in by["s3_bucket"]}
    assert buckets["public-assets"].public and not buckets["private-logs"].public
    records = {r.name: r for r in by["route53_record"]}
    assert records["www.example.com"].ips == [(ids["eip"], "dns_record")]
    assert records["intra.example.com"].ips == []  # 사설 IP는 매핑하지 않음
    assert by["apigw_rest"][0].public and by["apigw_rest"][0].ips == []


def test_private_ips_allowed_in_lab_mode(aws):
    r53 = aws.client("route53")
    zid = r53.create_hosted_zone(Name="lab.test", CallerReference="1")["HostedZone"]["Id"]
    r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": {
        "Name": "redis.lab.test", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "172.30.0.12"}]}}]})  # fmt: skip
    res = collect_account(aws, ACCOUNT, [REGION], resolver=fake_dns({}), allow_private=True)
    assert [r.ips for r in res.resources if r.name == "redis.lab.test"] == [[("172.30.0.12", "dns_record")]]


def test_unit_failure_is_isolated(aws, monkeypatch):
    from app.aws import collector

    def boom(*a, **k):
        raise RuntimeError("AccessDenied simulated")

    monkeypatch.setitem(collector.REGIONAL, "rds", boom)
    res = collect_account(aws, ACCOUNT, [REGION], resolver=fake_dns({}))
    assert "rds@us-east-1" in res.errors and "rds@us-east-1" not in res.ok and "ec2@us-east-1" in res.ok


def test_normalize_ingress():
    rules = normalize_ingress([
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "6", "FromPort": 3306, "ToPort": 3306, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "UserIdGroupPairs": [{"GroupId": "sg-1"}]},
    ])  # fmt: skip
    assert rules[0] == {"protocol": "-1", "from_port": 0, "to_port": 65535, "sources": ["0.0.0.0/0"], "world": True}
    assert rules[1]["protocol"] == "tcp" and rules[1]["world"]
    assert rules[2]["sources"] == ["sg:sg-1"] and not rules[2]["world"]


def test_assume_role_and_identity(aws):
    s = assume_role(f"arn:aws:iam::{ACCOUNT}:role/asm-readonly", "ext-123", sts_region=REGION, session_name="aws-asm")
    assert caller_account(s, sts_region=REGION) == ACCOUNT


@pytest.mark.parametrize(
    ("args", "field"),
    [
        (("12345", "arn:aws:iam::123456789012:role/r", "ext-1", ["us-east-1"]), "account_id"),
        (("123456789012", "arn:aws:iam::999999999999:role/r", "ext-1", ["us-east-1"]), "role_arn"),
        (("123456789012", "arn:aws:iam::123456789012:user/u", "ext-1", ["us-east-1"]), "role_arn"),
        (("123456789012", "arn:aws:iam::123456789012:role/r", "x", ["us-east-1"]), "external_id"),
        (("123456789012", "arn:aws:iam::123456789012:role/r", "ext-1", []), "regions"),
        (("123456789012", "arn:aws:iam::123456789012:role/r", "ext-1", ["mars-1"]), "regions"),
    ],
)
def test_validate_account_rejects(args, field):
    with pytest.raises(AwsInputError) as e:
        validate_account(*args)
    assert e.value.field == field


def test_validate_account_normalizes():
    a = validate_account(" 123456789012 ", "arn:aws:iam::123456789012:role/asm", "ext-1", ["ap-northeast-2", "us-east-1", "us-east-1"])
    assert a.account_id == "123456789012" and a.regions == ["ap-northeast-2", "us-east-1"]
