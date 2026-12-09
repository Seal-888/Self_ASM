"""애플리케이션 설정. 모든 값은 환경 변수(.env)에서 읽는다."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_ADMIN_TOKEN_LENGTH = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    asm_env: Literal["dev", "prod"] = "dev"

    # 인증 (MVP: 단일 관리자 토큰)
    admin_token: SecretStr

    # 인프라
    database_url: str = "postgresql+psycopg://asm:asm@localhost:5432/asm"
    redis_url: str = "redis://localhost:6379/0"

    # 스캔 정책 (Phase 1에서 사용)
    scan_max_ipv4_prefix: int = Field(default=22, ge=8, le=32)
    scan_max_ipv6_prefix: int = Field(default=120, ge=64, le=128)
    scan_allow_private: bool = False

    # 속도 제한 (보수적 기본값)
    naabu_rate: int = Field(default=300, ge=1, le=5000)
    naabu_concurrency: int = Field(default=25, ge=1, le=200)
    nuclei_rate_limit: int = Field(default=50, ge=1, le=1000)
    nuclei_concurrency: int = Field(default=10, ge=1, le=100)
    nuclei_exclude_tags: str = "intrusive,dos,fuzz"
    # info 심각도 결과 중 이 태그가 붙은 것만 보관 (나머지 info는 노이즈로 버림)
    nuclei_keep_info_tags: str = "panel,eol"
    nuclei_templates_dir: str | None = None

    # naabu 스캔 방식: c = TCP connect (권한 불필요, 기본), s = SYN (NET_RAW 필요)
    naabu_scan_type: Literal["c", "s"] = "c"
    nmap_services_path: str = "/usr/share/nmap/nmap-services"

    # 단계별 타임아웃(초)
    timeout_naabu_s: int = Field(default=3600, ge=10)
    timeout_nmap_per_host_s: int = Field(default=600, ge=10)
    timeout_httpx_s: int = Field(default=1800, ge=10)
    timeout_tlsx_s: int = Field(default=1800, ge=10)
    timeout_nuclei_s: int = Field(default=3600, ge=10)

    # 정기 스캔 cron을 해석할 시간대 (IANA 이름)
    schedule_timezone: str = "UTC"

    # 알림 (선택): 새 Critical/High finding이 생기면 Slack Incoming Webhook으로 보낸다. 비워 두면 끔.
    slack_webhook_url: SecretStr | None = None
    notify_min_severity: Literal["critical", "high", "medium"] = "high"
    # 알림·리포트에 넣을 대시보드 주소 (예: https://asm.example.com). 비워 두면 링크를 넣지 않는다.
    public_base_url: str | None = None

    # AWS 연동 (Phase 4). 기본 자격 증명은 boto3 기본 체인(운영: 스캐너 EC2 인스턴스 프로파일)으로 worker에서만 쓴다.
    aws_sts_region: str = "us-east-1"
    aws_role_session_name: str = "aws-asm"
    aws_call_timeout_s: int = Field(default=30, ge=5, le=300)
    aws_dns_timeout_s: float = Field(default=5.0, ge=0.5, le=30)
    prowler_bin: str = "/opt/prowler/bin/prowler"
    prowler_timeout_s: int = Field(default=7200, ge=60)

    @field_validator("schedule_timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        from zoneinfo import ZoneInfo

        ZoneInfo(v)  # 잘못된 이름이면 기동 시점에 실패
        return v

    @field_validator("slack_webhook_url")
    @classmethod
    def _slack(cls, v: SecretStr | None) -> SecretStr | None:
        if v is None or not v.get_secret_value():
            return None
        if not v.get_secret_value().startswith("https://hooks.slack.com/"):
            raise ValueError("SLACK_WEBHOOK_URL must start with https://hooks.slack.com/")
        return v

    @field_validator("admin_token")
    @classmethod
    def _token_strength(cls, v: SecretStr) -> SecretStr:
        raw = v.get_secret_value()
        if len(raw) < MIN_ADMIN_TOKEN_LENGTH:
            raise ValueError(f"ADMIN_TOKEN must be at least {MIN_ADMIN_TOKEN_LENGTH} characters")
        if raw.startswith("change-me"):
            raise ValueError("ADMIN_TOKEN still has the placeholder value from .env.example")
        return v

    @property
    def nuclei_excluded_tags(self) -> list[str]:
        return _csv(self.nuclei_exclude_tags)

    @property
    def nuclei_info_tags_to_keep(self) -> set[str]:
        return set(_csv(self.nuclei_keep_info_tags))


def _csv(value: str) -> list[str]:
    return [t.strip() for t in value.split(",") if t.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
