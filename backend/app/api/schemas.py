from datetime import datetime
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_serializer, field_validator

T = TypeVar("T")

Severity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["open", "fixed", "accepted"]
Profile = Literal["quick", "standard", "deep"]


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class ErrorDetail(BaseModel):
    code: str
    message: str


class _ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ── scope ──
class ScopeRuleIn(BaseModel):
    cidr: str = Field(max_length=64, examples=["203.0.113.0/24"])
    type: Literal["allow", "deny"]
    description: str | None = Field(default=None, max_length=500)


class ScopeRuleOut(_ORM):
    id: int
    cidr: Any
    type: str
    description: str | None
    created_by: str | None
    created_at: datetime

    @field_serializer("cidr")
    def _cidr(self, v: Any) -> str:
        return str(v)


# ── targets ──
TagStr = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")]


class TargetIn(BaseModel):
    value: str = Field(max_length=64, examples=["203.0.113.10", "203.0.113.0/28"])
    label: str | None = Field(default=None, max_length=200)
    tags: list[TagStr] = Field(default_factory=list, max_length=20)

    @field_validator("tags")
    @classmethod
    def _dedupe(cls, v: list[str]) -> list[str]:
        return sorted(set(v))


class TargetOut(_ORM):
    id: int
    value: Any
    label: str | None
    tags: list[str]
    created_by: str | None
    created_at: datetime
    schedule_enabled: bool = False
    schedule_cron: str | None = None
    schedule_profile: str = "standard"
    next_run_at: datetime | None = None
    last_scheduled_at: datetime | None = None
    last_schedule_error: str | None = None

    @field_serializer("value")
    def _value(self, v: Any) -> str:
        return str(v)


class ScheduleIn(BaseModel):
    enabled: bool
    cron: str | None = Field(default=None, max_length=100, examples=["0 3 * * *"])
    profile: Profile = "standard"


class SchedulePreview(BaseModel):
    cron: str
    timezone: str
    next_runs: list[datetime]


# ── scans ──
class ScanIn(BaseModel):
    target_id: int
    profile: Profile = "standard"


class StageProgress(BaseModel):
    """단계별 상태. 단계에 따라 targets, open_ports, findings 같은 카운트와 error가 추가된다."""

    model_config = ConfigDict(extra="allow")
    status: Literal["pending", "running", "done", "skipped", "failed", "cancelled"]
    error: str | None = None


class ScanProgress(BaseModel):
    model_config = ConfigDict(extra="allow")
    status: str | None = None
    current_stage: str | None = None
    percent: int = 0
    stages: dict[str, StageProgress] = Field(default_factory=dict)
    updated_at: str | None = None


class ScanProgressMessage(BaseModel):
    """WebSocket /api/v1/ws/scans/{id} 가 보내는 메시지 (문서화용으로 OpenAPI components에 포함)."""

    scan_id: int
    status: str
    progress: ScanProgress


class ScanOut(_ORM):
    id: int
    target_id: int
    target_value: str | None = None
    profile: str
    status: str
    progress: ScanProgress
    stats: dict[str, Any]
    error: str | None
    requested_by: str | None
    cancel_requested: bool = False
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


# ── assets ──
class WebEndpointOut(_ORM):
    id: int
    url: str
    scheme: str | None
    status_code: int | None
    title: str | None
    server: str | None
    technologies: list[str]
    first_seen: datetime
    last_seen: datetime


class CertificateOut(_ORM):
    id: int
    fingerprint_sha256: str
    subject: str | None
    sans: list[str]
    issuer: str | None
    not_before: datetime | None
    not_after: datetime | None
    tls_versions: list[str]
    ciphers: list[str]
    self_signed: bool
    expired: bool
    first_seen: datetime
    last_seen: datetime


class ServiceOut(_ORM):
    id: int
    port: int
    protocol: str
    service: str | None
    product: str | None
    version: str | None
    tunnel: str | None
    state: str
    first_seen: datetime
    last_seen: datetime
    web_endpoints: list[WebEndpointOut] = []
    certificates: list[CertificateOut] = []


class FindingOut(_ORM):
    id: int
    host_id: int
    ip: str
    port: int | None
    source: str
    rule_id: str
    title: str
    severity: str
    evidence: dict[str, Any]
    status: str
    status_note: str | None
    first_seen: datetime
    last_seen: datetime


class FindingPatch(BaseModel):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=2000)


class HostSummary(BaseModel):
    id: int
    ip: str
    reverse_dns: str | None
    risk_score: int
    open_ports: int
    open_findings: int
    max_severity: Severity | None
    first_seen: datetime
    last_seen: datetime


class HostDetail(HostSummary):
    services: list[ServiceOut]
    findings: list[FindingOut]
