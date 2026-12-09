"""호스트·finding 응답에 붙일 AWS 리소스 요약 (Assets·Findings 화면, 보고서·내보내기 공용)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import cast, select
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Session

from app.models import AwsAccount, AwsResource, AwsResourceIp

# 같은 IP에 여러 리소스가 붙을 때(EIP + 인스턴스 + Route53 레코드) 표시 순서
_KIND_ORDER = {"dedicated": 0, "dynamic": 1, "dns_record": 2}


def _ref(r: AwsResource, account_id: str, account_name: str | None, ip_kind: str | None = None) -> dict[str, Any]:
    return {"id": r.id, "account_id": account_id, "account_name": account_name, "arn": r.arn, "resource_type": r.resource_type,
            "region": r.region, "name": r.name, "tags": r.tags or {}, "ip_kind": ip_kind}  # fmt: skip


def refs_by_ip(db: Session, ips: list[str]) -> dict[str, list[dict[str, Any]]]:
    """IP → 그 IP에 연결된 활성 리소스 요약 목록."""
    if not ips:
        return {}
    q = (select(AwsResourceIp.ip, AwsResourceIp.kind, AwsResource, AwsAccount.account_id, AwsAccount.name)
         .join(AwsResource, AwsResource.id == AwsResourceIp.resource_id).join(AwsAccount)
         .where(AwsResource.active, AwsResourceIp.ip.in_([cast(i, INET) for i in set(ips)])))  # fmt: skip
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ip, kind, r, acct, acct_name in db.execute(q):
        out[str(ip)].append(_ref(r, acct, acct_name, kind))
    for refs in out.values():
        refs.sort(key=lambda x: (_KIND_ORDER.get(x["ip_kind"], 9), x["resource_type"], x["arn"]))
    return out


def refs_by_id(db: Session, resource_ids: list[int]) -> dict[int, dict[str, Any]]:
    if not resource_ids:
        return {}
    q = select(AwsResource, AwsAccount.account_id, AwsAccount.name).join(AwsAccount).where(AwsResource.id.in_(set(resource_ids)))
    return {r.id: _ref(r, acct, name) for r, acct, name in db.execute(q)}
