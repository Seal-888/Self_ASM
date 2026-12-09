from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditLog

SYSTEM_WORKER = "system:worker"


def audit(
    db: Session,
    *,
    actor: str,
    action: str,
    object_type: str,
    object_id: str | int | None = None,
    detail: dict[str, Any] | None = None,
    client_ip: str | None = None,
) -> None:
    """감사 로그 기록. 호출자의 트랜잭션에 포함된다(작업과 로그가 함께 커밋/롤백)."""
    db.add(
        AuditLog(
            actor=actor,
            action=action,
            object_type=object_type,
            object_id=str(object_id) if object_id is not None else None,
            detail=detail or {},
            client_ip=client_ip,
        )
    )
