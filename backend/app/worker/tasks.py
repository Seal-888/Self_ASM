from app.worker.celery_app import celery_app


@celery_app.task(name="asm.ping")
def ping() -> str:
    """워커 동작 확인용."""
    return "pong"
