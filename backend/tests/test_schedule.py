from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.core.config import get_settings
from app.models import AuditLog, ScanJob, ScopeRuleModel, Target
from app.worker.scheduler import SCHEDULER_ACTOR, run_due


def test_schedule_api_validates_and_computes_next_run(lab_api):
    api, target = lab_api
    url = f"/api/v1/targets/{target['id']}/schedule"
    r = api.put(url, json={"enabled": True, "cron": "*/10 * * * *", "profile": "quick"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "schedule_too_frequent"
    assert api.put(url, json={"enabled": True, "cron": "nope"}).json()["detail"]["code"] == "invalid_cron"
    assert api.put(url, json={"enabled": True}).json()["detail"]["code"] == "cron_required"

    r = api.put(url, json={"enabled": True, "cron": "0  3 * * *", "profile": "quick"})
    body = r.json()
    assert r.status_code == 200 and body["schedule_enabled"] and body["schedule_cron"] == "0 3 * * *"
    nxt = datetime.fromisoformat(body["next_run_at"])
    assert nxt > datetime.now(UTC) and nxt.minute == 0
    assert api.get("/api/v1/targets").json()["items"][0]["schedule_profile"] == "quick"

    off = api.put(url, json={"enabled": False, "cron": "0 3 * * *", "profile": "quick"}).json()
    assert off["schedule_enabled"] is False and off["next_run_at"] is None and off["schedule_cron"] == "0 3 * * *"


def test_schedule_preview(api):
    r = api.get("/api/v1/schedule/preview", params={"cron": "0 */6 * * *", "count": 3})
    assert r.status_code == 200 and len(r.json()["next_runs"]) == 3 and r.json()["timezone"] == "UTC"
    assert api.get("/api/v1/schedule/preview", params={"cron": "* * * * *"}).status_code == 422


def _due(db, target_id, cron="0 * * * *", profile="quick"):
    t = db.get(Target, target_id)
    t.schedule_enabled, t.schedule_cron, t.schedule_profile = True, cron, profile
    t.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    return t


def test_tick_starts_due_scan_and_advances(lab_api, db, fake_redis, enqueued):
    api, target = lab_api
    t = _due(db, target["id"])
    started = run_due(db, fake_redis, get_settings())
    assert len(started) == 1 and enqueued["jobs"] == started
    job = db.get(ScanJob, started[0])
    assert (job.requested_by, job.profile, job.status) == (SCHEDULER_ACTOR, "quick", "queued")
    db.refresh(t)
    assert t.next_run_at > datetime.now(UTC) and t.last_scheduled_at and t.last_schedule_error is None
    assert run_due(db, fake_redis, get_settings()) == []  # 다음 시각 전에는 다시 안 돎


def test_tick_skips_when_active_or_out_of_scope(lab_api, db, fake_redis, enqueued):
    api, target = lab_api
    _due(db, target["id"])
    run_due(db, fake_redis, get_settings())  # queued 잡 생성
    t = _due(db, target["id"])
    assert run_due(db, fake_redis, get_settings()) == []
    db.refresh(t)
    assert t.last_schedule_error.startswith("scan_active") and t.schedule_enabled

    db.query(ScanJob).update({"status": "succeeded"})
    db.query(ScopeRuleModel).delete()
    db.commit()
    t = _due(db, target["id"])
    assert run_due(db, fake_redis, get_settings()) == []
    db.refresh(t)
    assert t.last_schedule_error.startswith("scope_not_allowed") and t.next_run_at > datetime.now(UTC)
    assert db.scalar(select(AuditLog.id).where(AuditLog.action == "scan.schedule_skipped"))


def test_disabled_schedule_never_runs(lab_api, db, fake_redis, enqueued):
    api, target = lab_api
    t = _due(db, target["id"])
    t.schedule_enabled = False
    db.commit()
    assert run_due(db, fake_redis, get_settings()) == []
