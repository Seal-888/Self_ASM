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
    owner_team_id: int | None = Field(default=None, description="소유 팀. 비우면 전역 규칙 (admin만 봄, D-052)")


class ScopeRuleOut(_ORM):
    id: int
    cidr: Any
    type: str
    description: str | None
    owner_team_id: int | None = None
    managed_by: str | None = None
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
    host_id: int | None
    ip: str | None = Field(description="Prowler처럼 호스트 없이 AWS 리소스에만 붙은 finding은 None")
    resource_id: int | None = None
    resource: "AwsResourceRef | None" = None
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
    aws: list["AwsResourceRef"] = Field(default_factory=list, description="이 IP에 연결된 활성 AWS 리소스")


class HostDetail(HostSummary):
    services: list[ServiceOut]
    findings: list[FindingOut]
    aws_exposures: list["AwsPortExposure"] = Field(default_factory=list, description="SG 인터넷 개방 × 스캔 결과 (D-045)")


# ── AWS (Phase 4) ──
class AwsAccountIn(BaseModel):
    account_id: str = Field(max_length=12, examples=["123456789012"])
    name: str | None = Field(default=None, max_length=200)
    role_arn: str = Field(max_length=2048, examples=["arn:aws:iam::123456789012:role/aws-asm-readonly"])
    external_id: str = Field(max_length=1224)
    regions: list[str] = Field(max_length=30, examples=[["ap-northeast-2", "us-east-1"]])
    auto_register: bool = False
    prowler_enabled: bool = False


class AwsAccountPatch(BaseModel):
    """지정한 필드만 바꾼다. account_id는 바꿀 수 없다 (삭제 후 다시 등록)."""

    name: str | None = Field(default=None, max_length=200)
    role_arn: str | None = Field(default=None, max_length=2048)
    external_id: str | None = Field(default=None, max_length=1224)
    regions: list[str] | None = Field(default=None, max_length=30)
    auto_register: bool | None = None
    prowler_enabled: bool | None = None


class AwsJobOut(_ORM):
    id: int
    account_pk: int
    kind: str
    status: str
    trigger: str
    requested_by: str | None
    stats: dict[str, Any]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class AwsAccountOut(BaseModel):
    id: int
    account_id: str
    name: str | None
    role_arn: str
    external_id_hint: str = Field(description="ExternalId는 응답에서 가린다 (앞 2자와 길이만)")
    regions: list[str]
    auto_register: bool
    prowler_enabled: bool
    schedule_enabled: bool
    schedule_cron: str | None
    next_run_at: datetime | None
    verified_at: datetime | None
    last_collected_at: datetime | None
    created_by: str | None
    created_at: datetime
    resource_counts: dict[str, int] = Field(default_factory=dict)
    last_collect: AwsJobOut | None = None
    last_prowler: AwsJobOut | None = None


class AwsVerifyOut(BaseModel):
    ok: bool
    account_id: str | None = None
    error: str | None = None


class AwsScheduleIn(BaseModel):
    enabled: bool
    cron: str | None = Field(default=None, max_length=100, examples=["0 4 * * *"])


class AwsResourceIpOut(BaseModel):
    ip: str
    kind: Literal["dedicated", "dynamic", "dns_record"]


class AwsResourceOut(BaseModel):
    id: int
    account_pk: int
    account_id: str
    arn: str
    resource_type: str
    region: str
    name: str | None
    tags: dict[str, str]
    security_groups: list[str]
    public: bool
    active: bool
    details: dict[str, Any]
    ips: list[AwsResourceIpOut]
    first_seen: datetime
    last_seen: datetime


class AwsResourceRef(BaseModel):
    """호스트·finding에 붙는 AWS 리소스 요약."""

    id: int
    account_id: str
    account_name: str | None
    arn: str
    resource_type: str
    region: str
    name: str | None
    tags: dict[str, str]
    ip_kind: str | None = None


class AwsSgRule(BaseModel):
    sg: str
    protocol: str
    from_port: int
    to_port: int
    sources: list[str]
    resource: str


class AwsPortExposure(BaseModel):
    port: int | None = Field(description="넓은 범위 규칙은 None")
    verdict: Literal["confirmed", "potential"]
    scan_state: str | None = None
    rules: list[AwsSgRule]


FindingOut.model_rebuild()
HostSummary.model_rebuild()
HostDetail.model_rebuild()


# ── users / teams / audit (Phase 5) ──
Role = Literal["viewer", "operator", "admin"]


class TeamRefOut(_ORM):
    id: int
    name: str


class UserOut(_ORM):
    id: int
    issuer: str
    sub: str
    email: str | None
    name: str | None
    username: str | None
    role: Role | None
    active: bool
    created_at: datetime
    last_login_at: datetime | None
    teams: list[TeamRefOut]


class UserPatch(BaseModel):
    """보낸 필드만 바꾼다. role에 null을 보내면 권한을 회수한다."""

    role: Role | None = None
    active: bool | None = None
    team_ids: list[int] | None = Field(default=None, max_length=100)


class TeamIn(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[^\s].*$")
    description: str | None = Field(default=None, max_length=500)


class TeamPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100, pattern=r"^[^\s].*$")
    description: str | None = Field(default=None, max_length=500)


class TeamOut(_ORM):
    id: int
    name: str
    description: str | None
    created_at: datetime
    members: list[TeamRefOut] = []  # 사용자 id와 표시 이름
    rule_count: int = 0


class AuditLogOut(_ORM):
    id: int
    actor: str
    action: str
    object_type: str
    object_id: str | None
    detail: dict[str, Any]
    client_ip: Any
    created_at: datetime

    @field_serializer("client_ip")
    def _ip(self, v: Any) -> str | None:
        return str(v) if v is not None else None


class AuthConfig(BaseModel):
    """로그인 화면이 인증 전에 읽는 공개 설정. 비밀값은 없다."""

    oidc_enabled: bool
    issuer: str | None
    client_id: str | None
    scope: str
    break_glass_enabled: bool
