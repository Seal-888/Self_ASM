"""API → Celery 큐 전달. 테스트에서 이 모듈을 대체한다."""

from app.worker.celery_app import celery_app


def enqueue_scan(job_id: int) -> str:
    result = celery_app.send_task("asm.scan.run", args=[job_id], queue="scans")
    return result.id


def enqueue_report(job_id: int) -> str:
    return celery_app.send_task("asm.report.generate", args=[job_id], queue="default").id


def revoke(task_id: str) -> None:
    # 대기 중인 작업만 취소. 실행 중인 작업은 취소 플래그로 협조적 종료(run_tool이 하위 프로세스까지 정리).
    celery_app.control.revoke(task_id, terminate=False)
