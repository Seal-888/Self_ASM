"""Celery 앱. 스캔 파이프라인 태스크는 Phase 1에서 app/worker/tasks.py에 추가한다."""

from celery import Celery

from app.core.config import get_settings

_settings = get_settings()

celery_app = Celery(
    "asm",
    broker=_settings.redis_url,
    backend=_settings.redis_url,
    include=["app.worker.tasks"],
)
celery_app.conf.update(
    task_default_queue="default",
    task_routes={"asm.scan.*": {"queue": "scans"}, "asm.aws.prowler": {"queue": "scans"}},
    task_acks_late=True,  # 워커가 죽으면 재전달
    worker_prefetch_multiplier=1,  # 긴 스캔 작업을 한 워커가 몰아 가져가지 않도록
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    beat_schedule={
        "reap-stale-scans": {"task": "asm.maintenance.reap_stale_scans", "schedule": 60.0},
        "scheduled-scans": {"task": "asm.scheduler.tick", "schedule": 60.0},
    },
)
