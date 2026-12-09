"""AWS 계정 API·작업 실행 (D-041, D-044, D-046). moto로 수집까지 끝까지 돌린다."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.aws import jobs
from app.aws.prowler import parse_ocsf
from app.core.config import get_settings
from app.models import AuditLog, AwsAccount, AwsJob, Finding, ScopeRuleModel, Service, Target
from tests.test_aws_collector import ACCOUNT, aws, fake_dns, seed  # noqa: F401 - fixture 재사용

ROLE = f"arn:aws:iam::{ACCOUNT}:role/asm-readonly"
BODY = {"account_id": ACCOUNT, "name": "prod", "role_arn": ROLE, "external_id": "very-secret-external-id", "regions": ["us-east-1"]}


def create(api, **over):
    r = api.post("/api/v1/aws/accounts", json={**BODY, **over})
    assert r.status_code == 201, r.text
    return r.json()


def test_create_validates_and_masks(api):
    r = api.post("/api/v1/aws/accounts", json={**BODY, "role_arn": "arn:aws:iam::999999999999:role/x"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "invalid_role_arn"
    r = api.post("/api/v1/aws/accounts", json={**BODY, "regions": ["mars-1"]})
    assert r.json()["detail"]["code"] == "invalid_regions"
    a = create(api, regions=["us-east-1", "ap-northeast-2", "us-east-1"])
    assert a["regions"] == ["ap-northeast-2", "us-east-1"]
    assert a["external_id_hint"].startswith("ve") and "very-secret" not in api.get("/api/v1/aws/accounts").text
    assert api.post("/api/v1/aws/accounts", json=BODY).status_code == 409


def test_jobs_lock_and_prowler_opt_in(api, db, enqueued):
    a = create(api)
    r = api.post(f"/api/v1/aws/accounts/{a['id']}/collect")
    assert r.status_code == 202 and r.json()["status"] == "queued"
    assert enqueued["aws"] == [(r.json()["id"], "collect")]
    assert api.post(f"/api/v1/aws/accounts/{a['id']}/collect").json()["detail"]["code"] == "aws_job_active"
    assert api.post(f"/api/v1/aws/accounts/{a['id']}/prowler").json()["detail"]["code"] == "prowler_disabled"
    api.patch(f"/api/v1/aws/accounts/{a['id']}", json={"prowler_enabled": True})
    assert api.post(f"/api/v1/aws/accounts/{a['id']}/prowler").status_code == 202
    assert api.delete(f"/api/v1/aws/accounts/{a['id']}").json()["detail"]["code"] == "aws_job_active"
    assert {x["kind"] for x in api.get("/api/v1/aws/jobs", params={"account_pk": a["id"]}).json()["items"]} == {"collect", "prowler"}


def test_patch_external_id_is_not_audited_and_resets_verification(api, db):
    a = create(api)
    db.execute(AwsAccount.__table__.update().values(verified_at=datetime.now(UTC)))
    db.commit()
    r = api.patch(f"/api/v1/aws/accounts/{a['id']}", json={"external_id": "another-secret-value"})
    assert r.status_code == 200 and r.json()["verified_at"] is None
    log = db.scalars(select(AuditLog).where(AuditLog.action == "aws.account.update")).one()
    assert log.detail["external_id_changed"] and "another-secret" not in str(log.detail)
    assert api.patch(f"/api/v1/aws/accounts/{a['id']}", json={"regions": None}).status_code == 422


def test_verify_goes_through_worker(api, monkeypatch):
    from app.worker import dispatch

    a = create(api)
    monkeypatch.setattr(dispatch, "verify_aws_account", lambda pk: {"ok": False, "error": "AccessDenied: not authorized"})
    r = api.post(f"/api/v1/aws/accounts/{a['id']}/verify")
    assert r.json() == {"ok": False, "account_id": None, "error": "AccessDenied: not authorized"}


def test_verify_function_checks_account(db, aws):  # noqa: F811
    a = AwsAccount(account_id=ACCOUNT, role_arn=ROLE, external_id="x-1", regions=["us-east-1"])
    assert jobs.verify(a, get_settings(), session_factory=lambda *_: aws) == {"ok": True, "account_id": ACCOUNT}
    a.account_id = "210987654321"
    assert not jobs.verify(a, get_settings(), session_factory=lambda *_: aws)["ok"]

    def boom(*_):
        raise RuntimeError("no credentials")

    assert jobs.verify(a, get_settings(), session_factory=boom)["error"].startswith("RuntimeError")


def _collect(db, account_pk, session):
    j = AwsJob(account_pk=account_pk, kind="collect")
    db.add(j)
    db.commit()
    ids = seed(session) if not hasattr(session, "_seeded") else None
    session._seeded = True
    dns = {"pub-alb-1.us-east-1.elb.amazonaws.com": ["52.0.0.80"]}
    status = jobs.run_collect(db, j.id, get_settings(), session_factory=lambda *_: session, resolver=lambda n: dns.get(n, []))
    db.expire_all()
    return status, db.get(AwsJob, j.id), ids


def test_collect_end_to_end(api, db, aws):  # noqa: F811
    a = create(api, auto_register=True)
    status, job, ids = _collect(db, a["id"], aws)
    assert status == "succeeded", job.error
    assert job.stats["resources"]["ec2_instance"] == 1
    assert jobs.run_collect(db, job.id, get_settings()) == "skipped"  # 이미 끝난 작업은 다시 돌지 않는다

    acct = api.get(f"/api/v1/aws/accounts/{a['id']}").json()
    assert acct["last_collect"]["status"] == "succeeded" and acct["resource_counts"]["eip"] == 1
    res = api.get("/api/v1/aws/resources", params={"resource_type": "ec2_instance"}).json()["items"]
    assert res[0]["name"] == "web-1" and {"ip": "52.0.0.10", "kind": "dedicated"} in res[0]["ips"]
    assert api.get("/api/v1/aws/resources", params={"q": "PUB-ALB"}).json()["total"] == 1

    # 자동 등록: 전용 IP만 스코프·대상에
    scope = db.scalars(select(ScopeRuleModel).where(ScopeRuleModel.managed_by == f"aws:{a['id']}")).all()
    assert [str(s.cidr) for s in scope] == ["52.0.0.10/32"]
    assert db.scalar(select(Target).where(Target.managed_by == f"aws:{a['id']}")).tags == ["aws", ACCOUNT]

    # Assets: 호스트에 AWS 정보, 필터
    hosts = api.get("/api/v1/hosts", params={"aws": True}).json()["items"]
    by_ip = {h["ip"]: h for h in hosts}
    assert {"52.0.0.10", "52.0.0.80"} <= set(by_ip)
    eip = by_ip["52.0.0.10"]["aws"]
    assert eip[0]["ip_kind"] == "dedicated" and eip[0]["account_id"] == ACCOUNT and eip[0]["region"] == "us-east-1"
    assert {x["resource_type"] for x in eip} >= {"eip", "ec2_instance", "route53_record"}
    assert api.get("/api/v1/hosts", params={"aws_type": "alb"}).json()["items"][0]["ip"] == "52.0.0.80"
    assert api.get("/api/v1/hosts", params={"aws": False}).json()["total"] == 0

    # 443이 SG에서 0.0.0.0/0으로 열려 있다 → 스캔 결과가 없으므로 잠재 노출
    hid = by_ip["52.0.0.10"]["id"]
    detail = api.get(f"/api/v1/hosts/{hid}").json()
    assert [(e["port"], e["verdict"], e["scan_state"]) for e in detail["aws_exposures"]] == [(443, "potential", "unverified")]
    assert detail["findings"][0]["rule_id"] == "aws-sg-exposure-potential"

    # 스캔에서 443이 열린 것으로 확인되면, 다음 수집(상관 분석)에서 확인된 노출
    db.add(Service(host_id=hid, port=443, protocol="tcp", state="open"))
    db.commit()
    assert _collect(db, a["id"], aws)[0] == "succeeded"
    detail = api.get(f"/api/v1/hosts/{hid}").json()
    assert detail["aws_exposures"][0]["verdict"] == "confirmed"
    assert {f["rule_id"]: f["status"] for f in detail["findings"]} == {"aws-sg-exposure-confirmed": "open",
                                                                       "aws-sg-exposure-potential": "fixed"}  # fmt: skip
    csv = api.get("/api/v1/export/hosts.csv", params={"aws": True}).text
    assert f"{ACCOUNT}/us-east-1/eip" in csv

    # 자동 등록을 끄면 즉시 해제, 대상은 정기 스캔만 꺼진다
    api.patch(f"/api/v1/aws/accounts/{a['id']}", json={"auto_register": False})
    assert not db.scalars(select(ScopeRuleModel).where(ScopeRuleModel.managed_by.is_not(None))).all()
    assert api.delete(f"/api/v1/aws/accounts/{a['id']}").status_code == 204
    assert api.get("/api/v1/aws/resources").json()["total"] == 0


def test_collect_assume_role_failure(api, db):
    a = create(api)
    j = AwsJob(account_pk=a["id"], kind="collect")
    db.add(j)
    db.commit()

    def denied(*_):
        raise PermissionError("AccessDenied")

    assert jobs.run_collect(db, j.id, get_settings(), session_factory=denied) == "failed"
    db.refresh(j)
    assert j.error.startswith("AssumeRole 실패") and j.finished_at


def test_prowler_findings_without_host(api, db):
    from tests.test_aws_prowler import DATA

    a = create(api, prowler_enabled=True)
    j = AwsJob(account_pk=a["id"], kind="prowler")
    db.add(j)
    db.commit()
    findings = parse_ocsf(DATA)
    assert jobs.run_prowler_job(db, j.id, get_settings(), runner=lambda *_: findings) == "succeeded"
    r = api.get("/api/v1/findings", params={"source": "prowler", "sort": "ip"}).json()
    assert r["total"] == 4
    f = r["items"][0]
    assert f["ip"] is None and f["host_id"] is None and f["resource"]["account_id"] == ACCOUNT
    assert api.get("/api/v1/findings", params={"aws_account_pk": a["id"]}).json()["total"] == 4
    p = api.patch(f"/api/v1/findings/{f['id']}", json={"status": "accepted", "note": "known"})
    assert p.status_code == 200 and p.json()["resource"]["arn"] == f["resource"]["arn"]
    assert "arn:aws:ec2" in api.get("/api/v1/export/findings.csv", params={"source": "prowler"}).text

    j2 = AwsJob(account_pk=a["id"], kind="prowler")
    db.add(j2)
    db.commit()

    def crashed(*_):
        raise RuntimeError("prowler timed out")

    # 실패한 실행은 기존 결과를 해결 처리하지 않는다
    assert jobs.run_prowler_job(db, j2.id, get_settings(), runner=crashed) == "failed"
    assert db.query(Finding).filter(Finding.source == "prowler", Finding.status == "open").count() == 3


def test_schedule_and_reaper(api, db, enqueued):
    a = create(api, prowler_enabled=True)
    assert api.put(f"/api/v1/aws/accounts/{a['id']}/schedule", json={"enabled": True}).json()["detail"]["code"] == "cron_required"
    assert api.put(f"/api/v1/aws/accounts/{a['id']}/schedule", json={"enabled": True, "cron": "* * * * *"}).status_code == 422
    r = api.put(f"/api/v1/aws/accounts/{a['id']}/schedule", json={"enabled": True, "cron": "0 4 * * *"}).json()
    assert r["schedule_enabled"] and r["next_run_at"]

    later = datetime.fromisoformat(r["next_run_at"]) + timedelta(minutes=1)
    started = jobs.run_due_accounts(db, get_settings(), later)
    assert len(started) == 2 and {k for _, k in enqueued["aws"]} == {"collect", "prowler"}
    assert jobs.run_due_accounts(db, get_settings(), later) == []  # 다음 실행 시각이 밀렸다

    job = db.get(AwsJob, started[0])
    job.status, job.started_at = "running", later - timedelta(hours=3)
    db.commit()
    assert jobs.reap_stale_jobs(db, get_settings(), later) == [job.id]
    db.refresh(job)
    assert job.status == "failed" and job.error.startswith("worker_lost")


@pytest.mark.parametrize("path", ["/api/v1/aws/accounts", "/api/v1/aws/resources", "/api/v1/aws/jobs"])
def test_requires_auth(client, path):
    assert client.get(path).status_code == 401
