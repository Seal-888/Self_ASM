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
        return [t.strip() for t in self.nuclei_exclude_tags.split(",") if t.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
