"""Prowler 결과 통합 (D-047). fixture는 Prowler 5.54.0을 moto 서버에 실제로 돌린 출력에서 추린 것이다."""

import json
import stat
import sys
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from app.aws.prowler import build_command, parse_ocsf, run_prowler, store_prowler
from app.core.config import get_settings
from app.models import AwsAccount, AwsResource, AwsResourceIp, Finding, Host
from tests.fake_tools import FX

NOW = datetime(2026, 12, 1, tzinfo=UTC)
DATA = json.loads((FX / "prowler.ocsf.json").read_text())


def test_parse_ocsf():
    found = parse_ocsf(DATA)
    assert len(found) == 4
    ssh = next(f for f in found if f.check_id.endswith("tcp_port_22"))
    assert ssh.severity == "high" and ssh.resource_type == "AwsEc2SecurityGroup" and ssh.region == "us-east-1"
    assert ssh.resource_arn.startswith("arn:aws:ec2:us-east-1:123456789012:security-group/")
    assert "22" in ssh.status_detail and ssh.evidence["compliance"] and ssh.account_id == "123456789012"
    assert {f.severity for f in found} == {"high", "medium", "low"}
    assert parse_ocsf([{**DATA[0], "status_code": "PASS"}]) == []


@pytest.fixture
def account(db):
    a = AwsAccount(account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/asm", external_id="ext-1",
                   regions=["us-east-1"], prowler_enabled=True)  # fmt: skip
    db.add(a)
    db.commit()
    return a


def test_build_command_is_list_without_shell(account):
    cmd = build_command(get_settings(), account, "out-dir")
    assert cmd[:2] == ["/opt/prowler/bin/prowler", "aws"]
    assert cmd[cmd.index("--role") + 1] == account.role_arn and cmd[cmd.index("--external-id") + 1] == "ext-1"
    assert "--ignore-exit-code-3" in cmd and cmd[cmd.index("--status") + 1] == "FAIL"


def test_store_links_resources_and_hosts(db, account):
    found = parse_ocsf(DATA)
    inst_arn = next(f.resource_arn for f in found if f.resource_type == "AwsEc2Instance")
    # 수집기가 이미 아는 인스턴스: 공인 IP 하나 → 호스트와 연결
    r = AwsResource(account_pk=account.id, arn=inst_arn, resource_type="ec2_instance", region="us-east-1", name="web")
    db.add(r)
    db.flush()
    db.add_all([AwsResourceIp(resource_id=r.id, ip="52.0.0.10", kind="dedicated"), Host(ip="52.0.0.10")])
    db.commit()

    stats = store_prowler(db, account, found, NOW, job_id=7)
    db.commit()
    assert stats["fail"] == 4 and stats["by_severity"] == {"low": 1, "high": 2, "medium": 1} and len(stats["hosts"]) == 1
    rows = {f.rule_id: f for f in db.scalars(select(Finding).where(Finding.source == "prowler"))}
    inst_f = next(f for f in rows.values() if f.resource_id == r.id)
    assert inst_f.host_id is not None and inst_f.port is None
    sg_f = next(f for k, f in rows.items() if k.endswith("tcp_port_22"))
    assert sg_f.host_id is None and sg_f.resource_id is not None  # SG는 호스트가 아니라 리소스에 붙는다
    stub = db.get(AwsResource, sg_f.resource_id)
    assert stub.details["stub"] and stub.resource_type == "AwsEc2SecurityGroup"

    # 다음 실행에서 사라진 FAIL은 자동 해결, 같은 결과는 중복 없이 갱신
    stats = store_prowler(db, account, [f for f in found if not f.check_id.endswith("tcp_port_22")], NOW, job_id=8)
    db.commit()
    assert stats["resolved"] == 1
    db.refresh(sg_f)
    assert sg_f.status == "fixed" and "#8" in sg_f.status_note
    assert db.scalar(select(Finding.id).where(Finding.source == "prowler").order_by(Finding.id.desc())) == max(f.id for f in rows.values())


def test_run_prowler_with_fake_binary(tmp_path, monkeypatch, account):
    """run_tool로 실행 → --output-directory/--output-filename 경로의 OCSF 파일을 읽는다."""
    fake = tmp_path / "prowler"
    fake.write_text(f"""#!{sys.executable}
import shutil, sys
a = sys.argv
assert a[1] == "aws" and "--external-id" in a
out, name = a[a.index("--output-directory") + 1], a[a.index("--output-filename") + 1]
shutil.copy({str(FX / "prowler.ocsf.json")!r}, f"{{out}}/{{name}}.ocsf.json")
""")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PROWLER_BIN", str(fake))
    get_settings.cache_clear()
    assert len(run_prowler(get_settings(), account)) == 4


def test_prowler_env_excludes_app_secrets(monkeypatch):
    from app.aws.prowler import prowler_env

    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://moto:5000")
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")
    env = prowler_env()
    assert env["AWS_ENDPOINT_URL"] == "http://moto:5000" and "PATH" in env
    assert "DATABASE_URL" not in env and "ADMIN_TOKEN" not in env
