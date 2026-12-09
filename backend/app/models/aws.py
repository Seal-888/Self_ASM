"""AWS 계정 연동 (Phase 4). docs/DECISIONS.md D-041 ~ D-047."""

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models._types import created_at, seen_at, str_enum

AWS_JOB_KINDS = ("collect", "prowler")
AWS_JOB_STATUSES = ("queued", "running", "succeeded", "partial", "failed")

# 공인 IP의 성격 (D-042)
#   dedicated : 계정 전용 고정 IP (EC2 공인 IP, EIP, NLB EIP). 자동 등록 대상
#   dynamic   : 계정 리소스지만 AWS가 바꿀 수 있는 IP (ALB/Classic ELB, 퍼블릭 RDS의 DNS 해석 결과). 매핑만
#   dns_record: Route53 레코드 값. 계정 소유가 아닐 수도 있다. 매핑만
IP_KINDS = ("dedicated", "dynamic", "dns_record")


class AwsAccount(Base):
    __tablename__ = "aws_accounts"

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[str] = mapped_column(String(12), nullable=False, unique=True)
    name: Mapped[str | None] = mapped_column(String(200))
    role_arn: Mapped[str] = mapped_column(String(2048), nullable=False)
    # AssumeRole 신뢰 정책의 sts:ExternalId 조건 값. API 응답에서는 가린다.
    external_id: Mapped[str] = mapped_column(String(1224), nullable=False)
    regions: Mapped[list[str]] = mapped_column(ARRAY(String(32)), nullable=False)
    auto_register: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    prowler_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    # 정기 수집 (Phase 3 스케줄러 재사용)
    schedule_cron: Mapped[str | None] = mapped_column(String(100))
    schedule_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = created_at()

    resources = relationship("AwsResource", back_populates="account", cascade="all, delete-orphan", passive_deletes=True)
    jobs = relationship("AwsJob", back_populates="account", cascade="all, delete-orphan", passive_deletes=True)


class AwsJob(Base):
    """수집 또는 Prowler 실행 1회."""

    __tablename__ = "aws_jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    account_pk: Mapped[int] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(str_enum(*AWS_JOB_KINDS, name="aws_job_kind"), nullable=False)
    status: Mapped[str] = mapped_column(str_enum(*AWS_JOB_STATUSES, name="aws_job_status"), nullable=False, server_default="queued")
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, server_default="manual")
    requested_by: Mapped[str | None] = mapped_column(String(200))
    celery_task_id: Mapped[str | None] = mapped_column(String(64))
    # 수집: {"resources": {type: n}, "new": [...], "removed": [...], "errors": {"ec2@us-east-1": "..."}, ...}
    stats: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    account = relationship("AwsAccount", back_populates="jobs")


class AwsResource(Base):
    __tablename__ = "aws_resources"
    __table_args__ = (Index("ix_aws_resources_account_type", "account_pk", "resource_type"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    account_pk: Mapped[int] = mapped_column(ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False)
    arn: Mapped[str] = mapped_column(String(2048), nullable=False, unique=True)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False)
    region: Mapped[str] = mapped_column(String(32), nullable=False)  # 글로벌 서비스는 "global"
    name: Mapped[str | None] = mapped_column(String(512))
    tags: Mapped[dict[str, str]] = mapped_column(JSONB, nullable=False, server_default="{}")
    security_groups: Mapped[list[str]] = mapped_column(ARRAY(String(64)), nullable=False, server_default="{}")
    public: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    # 최근 수집에서 보이지 않으면 false (그 서비스·리전 수집이 성공했을 때만, D-043)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    last_job_id: Mapped[int | None] = mapped_column(ForeignKey("aws_jobs.id", ondelete="SET NULL"))
    first_seen: Mapped[datetime] = seen_at()
    last_seen: Mapped[datetime] = seen_at()

    account = relationship("AwsAccount", back_populates="resources")
    ips = relationship("AwsResourceIp", back_populates="resource", cascade="all, delete-orphan", passive_deletes=True)


class AwsResourceIp(Base):
    __tablename__ = "aws_resource_ips"
    __table_args__ = (UniqueConstraint("resource_id", "ip", name="uq_aws_resource_ips_resource_ip"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    resource_id: Mapped[int] = mapped_column(ForeignKey("aws_resources.id", ondelete="CASCADE"), nullable=False)
    ip: Mapped[str] = mapped_column(INET, nullable=False, index=True)
    kind: Mapped[str] = mapped_column(str_enum(*IP_KINDS, name="aws_ip_kind"), nullable=False)
    first_seen: Mapped[datetime] = seen_at()
    last_seen: Mapped[datetime] = seen_at()

    resource = relationship("AwsResource", back_populates="ips")
