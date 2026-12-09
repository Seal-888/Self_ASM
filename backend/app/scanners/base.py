"""스캐너 공통 인터페이스.

각 파이프라인 단계(naabu, nmap, httpx, tlsx, nuclei)는 `Scanner`를 구현한다.
- 입력: `ScanContext` (검증, 정규화가 끝난 IP 목록과 이전 단계 결과)
- 출력: `StageResult` (도구에 독립적인 정규화된 결과)
파이프라인은 단계를 순서대로 실행하면서 결과를 context에 누적한다. 따라서 도구를 교체하거나
단계를 추가할 때 다른 단계는 수정할 필요가 없다.

보안 규칙 (모든 구현체 필수):
- 외부 도구 실행은 `run_tool()`만 사용한다 (리스트 인자, shell=False, 타임아웃).
- 대상 값은 `ipaddress` 객체를 str()로 변환한 것만 인자로 넘긴다.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar, Protocol

from app.core.config import Settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class OpenPort:
    ip: IPAddress
    port: int
    protocol: str = "tcp"


@dataclass
class ServiceInfo:
    ip: IPAddress
    port: int
    protocol: str = "tcp"
    service: str | None = None
    product: str | None = None
    version: str | None = None
    tunnel: str | None = None  # "ssl" 이면 TLS 위에서 동작


@dataclass
class WebEndpointInfo:
    ip: IPAddress
    port: int
    url: str
    scheme: str | None = None
    status_code: int | None = None
    title: str | None = None
    server: str | None = None
    technologies: list[str] = field(default_factory=list)


@dataclass
class CertificateInfo:
    ip: IPAddress
    port: int
    fingerprint_sha256: str
    subject: str | None = None
    sans: list[str] = field(default_factory=list)
    issuer: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    tls_versions: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)
    self_signed: bool = False
    expired: bool = False


@dataclass
class FindingInfo:
    ip: IPAddress
    port: int | None
    source: str  # rule | nuclei | tlsx | ...
    rule_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    evidence: dict[str, Any] = field(default_factory=dict)
    dedupe_key: str = ""  # 같은 규칙이라도 위치(URL 등)가 다르면 별도 finding


@dataclass
class StageResult:
    stage: str
    open_ports: list[OpenPort] = field(default_factory=list)
    services: list[ServiceInfo] = field(default_factory=list)
    web_endpoints: list[WebEndpointInfo] = field(default_factory=list)
    certificates: list[CertificateInfo] = field(default_factory=list)
    findings: list[FindingInfo] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class ScanContext:
    scan_job_id: int
    profile: str  # quick | standard | deep
    targets: list[IPAddress]
    ports: list[int] | None  # 스캔할 TCP 포트. None이면 전체(1-65535)
    # 스캔 기준 시각. 만료 판정 등 '지금'이 필요한 모든 단계가 이 값을 쓴다 (단계 간 일관성, 테스트 결정성)
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    results: dict[str, StageResult] = field(default_factory=dict)

    def all(self, attr: str) -> list[Any]:
        """지금까지 모든 단계 결과에서 특정 항목(open_ports, services 등)을 모은다."""
        out: list[Any] = []
        for r in self.results.values():
            out.extend(getattr(r, attr))
        return out


CancelCheck = Callable[[], bool]


class ToolRunner(Protocol):
    def __call__(self, args: list[str], *, timeout_s: int, stdin: str | None = None, should_cancel: CancelCheck | None = None) -> str: ...


class Scanner(ABC):
    name: ClassVar[str]

    def __init__(self, settings: Settings, runner: ToolRunner | None = None, should_cancel: CancelCheck | None = None):
        self.settings = settings
        self.runner: ToolRunner = runner or run_tool
        self.should_cancel = should_cancel

    @abstractmethod
    def applies_to(self, ctx: ScanContext) -> bool:
        """이 프로파일/컨텍스트에서 실행할 단계인지 (예: quick 프로파일은 nuclei 생략)."""

    @abstractmethod
    def run(self, ctx: ScanContext) -> StageResult:
        """도구를 실행하고 정규화된 결과를 돌려준다. 도구 실패는 ToolError로 올린다."""

    def exec(self, args: list[str], *, timeout_s: int, stdin: str | None = None) -> str:
        return self.runner(args, timeout_s=timeout_s, stdin=stdin, should_cancel=self.should_cancel)


class ToolError(RuntimeError):
    pass


class ToolCancelled(ToolError):
    pass


def run_tool(args: list[str], *, timeout_s: int, stdin: str | None = None, should_cancel: CancelCheck | None = None,
             env: dict[str, str] | None = None) -> str:  # fmt: skip
    """외부 도구를 안전하게 실행한다. 항상 리스트 인자, shell=False.

    1초마다 취소 여부를 확인하고, 취소되거나 시간이 넘으면 프로세스를 종료한다.
    env를 주면 그 환경 변수만 넘긴다 (None이면 상속).
    """
    if not args or not all(isinstance(a, str) for a in args):
        raise ToolError("tool arguments must be a non-empty list of str")
    try:
        proc = subprocess.Popen(  # noqa: S603 - 리스트 인자, shell=False
            args,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
            env=env,
        )
    except FileNotFoundError as e:
        raise ToolError(f"{args[0]} is not installed") from e

    deadline = time.monotonic() + timeout_s
    pending_input = stdin
    while True:
        try:
            out, err = proc.communicate(input=pending_input, timeout=1)
            break
        except subprocess.TimeoutExpired:
            pending_input = None  # 입력은 첫 호출에서 이미 전달됨
            if should_cancel is not None and should_cancel():
                _kill(proc)
                raise ToolCancelled(f"{args[0]} cancelled") from None
            if time.monotonic() > deadline:
                _kill(proc)
                raise ToolError(f"{args[0]} timed out after {timeout_s}s") from None

    if proc.returncode != 0:
        raise ToolError(f"{args[0]} exited with {proc.returncode}: {_ANSI.sub('', err)[-500:].strip()}")
    return out


_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _kill(proc: subprocess.Popen[str]) -> None:
    proc.kill()
    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        pass
