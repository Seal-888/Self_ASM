from datetime import UTC, datetime

from sqlalchemy import DateTime, Enum, func
from sqlalchemy.orm import mapped_column

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 ... critical=4


def utcnow() -> datetime:
    return datetime.now(UTC)


def str_enum(*values: str, name: str) -> Enum:
    """DB 네이티브 ENUM 대신 VARCHAR + CHECK 제약. 값 추가 시 마이그레이션이 단순하다."""
    return Enum(*values, name=name, native_enum=False, create_constraint=True, length=32)


def created_at():
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def seen_at():
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
