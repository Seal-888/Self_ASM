"""Prowler 실행과 결과 통합 (D-047).

- worker 이미지의 별도 venv(/opt/prowler)에 설치된 CLI를 run_tool(리스트 인자, shell=False, 타임아웃, 취소)로 실행한다.
- 대상 계정에는 수집과 같은 역할로 AssumeRole한다(--role, --external-id). 기본 자격 증명은 worker의 것을 쓴다.
- FAIL 결과만 JSON-OCSF로 받아 findings(source=prowler)에 넣는다. Prowler 결과는 IP가 아니라 리소스(ARN)에 대한 것이므로
  aws_resources에 붙이고(resource_id), 그 리소스가 호스트 하나와 연결되면 host_id도 채운다.
- 실행이 성공했을 때만, 이번 결과에 없는 이 계정의 open Prowler finding을 fixed로 바꾼다.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import AwsAccount, AwsResource, AwsResourceIp, Finding, Host
from app.scanners.base import CancelCheck, run_tool

SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "info", "info": "info"}
OUTPUT_NAME = "asm"


@dataclass
class ProwlerFinding:
    check_id: str
    title: str
    severity: str
    status_detail: str
    resource_arn: str
    resource_type: str
    resource_name: str | None
    region: str
    account_id: str
    evidence: dict[str, Any]

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(f"prowler|{self.check_id}|{self.resource_arn}|{self.region}".encode()).hexdigest()


# Prowler에 넘기는 환경 변수. ADMIN_TOKEN, DATABASE_URL 같은 worker 비밀값은 넘기지 않는다.
_ENV_KEEP = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
             "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE")  # fmt: skip


def prowler_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k in _ENV_KEEP or k.startswith("AWS_")}


def build_command(settings: Settings, account: AwsAccount, out_dir: str) -> list[str]:
    return [
        settings.prowler_bin, "aws",
        "--role", account.role_arn, "--external-id", account.external_id,
        "--role-session-name", f"{settings.aws_role_session_name}-prowler",
        "--filter-region", *account.regions,
        "--status", "FAIL", "--output-formats", "json-ocsf", "--output-directory", out_dir, "--output-filename", OUTPUT_NAME,
        "--ignore-exit-code-3", "--no-banner", "--no-color",
    ]  # fmt: skip


def parse_ocsf(data: list[dict]) -> list[ProwlerFinding]:
    out = []
    for x in data:
        if x.get("status_code") != "FAIL":
            continue
        info = x.get("finding_info") or {}
        meta = x.get("metadata") or {}
        res = (x.get("resources") or [{}])[0]
        remediation = x.get("remediation") or {}
        check = meta.get("event_code") or (info.get("analytic") or {}).get("uid") or "unknown"
        out.append(ProwlerFinding(
            check_id=check, title=info.get("title") or check,
            severity=SEVERITY.get(str(x.get("severity", "")).lower(), "info"),
            status_detail=x.get("status_detail") or x.get("message") or "",
            resource_arn=res.get("uid") or f"prowler:{check}:{(x.get('cloud') or {}).get('region')}",
            resource_type=res.get("type") or "unknown", resource_name=res.get("name"),
            region=res.get("region") or (x.get("cloud") or {}).get("region") or "global",
            account_id=str(((x.get("cloud") or {}).get("account") or {}).get("uid") or ""),
            evidence={
                "check_id": check, "status_detail": x.get("status_detail"), "risk": x.get("risk_details"),
                "remediation": remediation.get("desc"), "references": remediation.get("references", [])[:5],
                "compliance": sorted(((x.get("unmapped") or {}).get("compliance") or {}).keys()),
                "service": (info.get("analytic") or {}).get("category"), "resource_type": res.get("type"),
                "prowler_version": (meta.get("product") or {}).get("version"),
            },
        ))  # fmt: skip
    return out


def run_prowler(settings: Settings, account: AwsAccount, should_cancel: CancelCheck | None = None) -> list[ProwlerFinding]:
    with tempfile.TemporaryDirectory(prefix="prowler-") as out_dir:
        run_tool(build_command(settings, account, out_dir), timeout_s=settings.prowler_timeout_s, should_cancel=should_cancel,
                 env=prowler_env())  # fmt: skip
        path = Path(out_dir) / f"{OUTPUT_NAME}.ocsf.json"
        if not path.exists():
            return []
        return parse_ocsf(json.loads(path.read_text() or "[]"))


def _resource_ids(db: Session, account: AwsAccount, findings: list[ProwlerFinding], now: datetime) -> dict[str, int]:
    """ARN → aws_resources.id. 수집기가 모르는 리소스(EBS, IAM 등)는 stub 행으로 만든다."""
    arns = sorted({f.resource_arn for f in findings})
    known = dict(db.execute(select(AwsResource.arn, AwsResource.id).where(AwsResource.arn.in_(arns))).all()) if arns else {}
    for f in findings:
        if f.resource_arn in known:
            continue
        rid = db.execute(
            insert(AwsResource)
            .values(account_pk=account.id, arn=f.resource_arn, resource_type=f.resource_type[:32], region=f.region[:32],
                    name=(f.resource_name or None) and f.resource_name[:512], details={"stub": True, "source": "prowler"},
                    first_seen=now, last_seen=now)
            .on_conflict_do_update(index_elements=[AwsResource.arn], set_={"last_seen": now})
            .returning(AwsResource.id)
        ).scalar_one()  # fmt: skip
        known[f.resource_arn] = rid
    return known


def _single_host(db: Session, resource_ids: list[int]) -> dict[int, int]:
    """리소스 → 호스트 (연결된 호스트가 정확히 하나일 때만)."""
    if not resource_ids:
        return {}
    rows = db.execute(
        select(AwsResourceIp.resource_id, func.array_agg(func.distinct(Host.id)))
        .join(Host, Host.ip == AwsResourceIp.ip)
        .where(AwsResourceIp.resource_id.in_(resource_ids), AwsResourceIp.kind.in_(("dedicated", "dynamic")))
        .group_by(AwsResourceIp.resource_id)
    ).all()  # fmt: skip
    return {rid: hosts[0] for rid, hosts in rows if len(hosts) == 1}


def store_prowler(db: Session, account: AwsAccount, findings: list[ProwlerFinding], now: datetime, job_id: int) -> dict[str, Any]:
    rid = _resource_ids(db, account, findings, now)
    hosts = _single_host(db, sorted(set(rid.values())))
    seen: set[str] = set()
    for f in findings:
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        resource_id = rid[f.resource_arn]
        fields = {"severity": f.severity, "title": f.title, "evidence": {**f.evidence, "aws_job_id": job_id}, "last_seen": now,
                  "host_id": hosts.get(resource_id), "resource_id": resource_id}  # fmt: skip
        stmt = insert(Finding).values(source="prowler", rule_id=f.check_id[:200], port=None, status="open", fingerprint=f.fingerprint,
                                      first_seen=now, **fields)  # fmt: skip
        reopen = case((Finding.status == "fixed", "open"), else_=Finding.status)
        db.execute(stmt.on_conflict_do_update(index_elements=[Finding.fingerprint], set_={**fields, "status": reopen}))

    stale = db.scalars(
        select(Finding).join(AwsResource, AwsResource.id == Finding.resource_id)
        .where(Finding.source == "prowler", Finding.status == "open", AwsResource.account_pk == account.id)
    ).all()  # fmt: skip
    resolved = 0
    for f in stale:
        if f.fingerprint not in seen:
            f.status = "fixed"
            f.status_note = f"자동 해결: Prowler 실행(AWS 작업 #{job_id})에서 더 이상 FAIL이 아님"
            resolved += 1
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    return {"fail": len(seen), "by_severity": by_sev, "resolved": resolved, "hosts": sorted(set(hosts.values()))}
