from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models._types import seen_at, str_enum


class Host(Base):
    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(INET, nullable=False, unique=True)
    reverse_dns: Mapped[str | None] = mapped_column(String(255))
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    aws_resource_id: Mapped[int | None] = mapped_column()  # Phase 4: aws_resources FK
    last_scan_job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"))
    first_seen: Mapped[datetime] = seen_at()
    last_seen: Mapped[datetime] = seen_at()

    services = relationship("Service", back_populates="host", cascade="all, delete-orphan", passive_deletes=True)
    findings = relationship("Finding", back_populates="host", cascade="all, delete-orphan", passive_deletes=True)


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (UniqueConstraint("host_id", "port", "protocol", name="uq_services_host_port_proto"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False, server_default="tcp")
    service: Mapped[str | None] = mapped_column(String(100))
    product: Mapped[str | None] = mapped_column(String(200))
    version: Mapped[str | None] = mapped_column(String(200))
    tunnel: Mapped[str | None] = mapped_column(String(16))  # nmap: ssl
    state: Mapped[str] = mapped_column(str_enum("open", "closed", name="service_state"), nullable=False)
    first_seen: Mapped[datetime] = seen_at()
    last_seen: Mapped[datetime] = seen_at()

    host = relationship("Host", back_populates="services")
    web_endpoints = relationship("WebEndpoint", cascade="all, delete-orphan", passive_deletes=True)
    certificates = relationship("Certificate", cascade="all, delete-orphan", passive_deletes=True)


class WebEndpoint(Base):
    __tablename__ = "web_endpoints"
    __table_args__ = (UniqueConstraint("service_id", "url", name="uq_web_endpoints_service_url"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    scheme: Mapped[str | None] = mapped_column(String(8))
    status_code: Mapped[int | None] = mapped_column(Integer)
    title: Mapped[str | None] = mapped_column(Text)
    server: Mapped[str | None] = mapped_column(String(255))
    technologies: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default="[]")
    screenshot_path: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime] = seen_at()
    last_seen: Mapped[datetime] = seen_at()


class Certificate(Base):
    __tablename__ = "certificates"
    __table_args__ = (UniqueConstraint("service_id", "fingerprint_sha256", name="uq_certificates_service_fp"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True)
    fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    subject: Mapped[str | None] = mapped_column(Text)
    sans: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, server_default="{}")
    issuer: Mapped[str | None] = mapped_column(Text)
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    tls_versions: Mapped[list[str]] = mapped_column(ARRAY(String(16)), nullable=False, server_default="{}")
    ciphers: Mapped[list[str]] = mapped_column(ARRAY(String(128)), nullable=False, server_default="{}")
    self_signed: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    expired: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    first_seen: Mapped[datetime] = seen_at()
    last_seen: Mapped[datetime] = seen_at()
