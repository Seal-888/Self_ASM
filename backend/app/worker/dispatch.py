"""API → Celery 큐 전달. 테스트에서 이 모듈을 대체한다."""

from app.worker.celery_app import celery_app


def enqueue_scan(job_id: int) -> str:
    result = celery_app.send_task("asm.scan.run", args=[job_id], queue="scans")
    return result.id


def enqueue_report(job_id: int) -> str:
    return celery_app.send_task("asm.report.generate", args=[job_id], queue="default").id


def enqueue_aws(job_id: int, kind: str) -> str:
    # Prowler는 수십 분 걸릴 수 있어 스캔 큐에서 돌린다 (default 큐의 짧은 작업을 막지 않게)
    queue = "scans" if kind == "prowler" else "default"
    return celery_app.send_task(f"asm.aws.{kind}", args=[job_id], queue=queue).id


def verify_aws_account(account_pk: int, timeout_s: float = 45) -> dict:
    """AWS 자격 증명은 worker에만 있으므로 연결 확인도 worker가 하고 API는 결과를 기다린다."""
    return celery_app.send_task("asm.aws.verify", args=[account_pk], queue="default").get(timeout=timeout_s)


def revoke(task_id: str) -> None:
    # 대기 중인 작업만 취소. 실행 중인 작업은 취소 플래그로 협조적 종료(run_tool이 하위 프로세스까지 정리).
    celery_app.control.revoke(task_id, terminate=False)
