"""docs/aws-iam-policy.json과 CloudFormation 템플릿의 권한이 같은지, 수집기가 쓰는 API가 모두 허용되는지."""

import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


class _CfnLoader(yaml.SafeLoader):
    pass


_CfnLoader.add_multi_constructor("!", lambda loader, suffix, node: None)


def _actions(statements) -> set[str]:
    out = set()
    for st in statements:
        acts = st["Action"]
        out |= {acts} if isinstance(acts, str) else set(acts)
    return out


def test_policy_doc_matches_cloudformation():
    doc = json.loads((ROOT / "docs/aws-iam-policy.json").read_text())
    cfn = yaml.load((ROOT / "deploy/aws/asm-readonly-role.yaml").read_text(), Loader=_CfnLoader)  # noqa: S506 - SafeLoader 파생
    inline = cfn["Resources"]["AsmReadOnlyRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    assert _actions(doc["Statement"]) == _actions(inline)
    assert all(st["Effect"] == "Allow" for st in doc["Statement"])
    # 쓰기 권한이 섞이지 않았는지
    assert not [a for a in _actions(doc["Statement"]) if not re.match(r"^[a-z0-9-]+:(Describe|List|Get|GET)", a)]


# collector.py가 부르는 API → 필요한 IAM 액션
CALLS = {
    "describe_instances": "ec2:DescribeInstances", "describe_addresses": "ec2:DescribeAddresses",
    "describe_security_groups": "ec2:DescribeSecurityGroups", "describe_network_interfaces": "ec2:DescribeNetworkInterfaces",
    "describe_load_balancers": "elasticloadbalancing:DescribeLoadBalancers", "describe_tags": "elasticloadbalancing:DescribeTags",
    "describe_db_instances": "rds:DescribeDBInstances", "get_rest_apis": "apigateway:GET", "get_apis": "apigateway:GET",
    "list_distributions": "cloudfront:ListDistributions", "list_tags_for_resource": "cloudfront:ListTagsForResource",
    "list_buckets": "s3:ListAllMyBuckets", "get_bucket_location": "s3:GetBucketLocation",
    "get_bucket_policy_status": "s3:GetBucketPolicyStatus", "get_public_access_block": "s3:GetBucketPublicAccessBlock",
    "get_bucket_tagging": "s3:GetBucketTagging", "list_hosted_zones": "route53:ListHostedZones",
    "list_resource_record_sets": "route53:ListResourceRecordSets",
}  # fmt: skip


def test_collector_calls_are_allowed():
    src = (ROOT / "backend/app/aws/collector.py").read_text()
    used = set(re.findall(r"\.(?:get_paginator\(\")?((?:describe|list|get)_[a-z_]+)", src)) - {"get_paginator"}
    unknown = used - set(CALLS)
    assert not unknown, f"collector가 새 API를 부른다. CALLS와 IAM 정책에 추가하라: {unknown}"
    allowed = _actions(json.loads((ROOT / "docs/aws-iam-policy.json").read_text())["Statement"])
    assert {CALLS[c] for c in used} <= allowed
    assert "s3:GetAccountPublicAccessBlock" in allowed  # s3control.get_public_access_block
