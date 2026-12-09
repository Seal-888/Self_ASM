"""대상 입력 검증과 스코프 판정.

순수 함수로만 구성해서 API(1차)와 Worker(2차)가 같은 로직을 공유한다.
- parse_target: 문자열 → 정규화된 ip_network (사용자 문자열은 여기서 끝나고 이후엔 객체만 다룬다)
- validate_target: 형식 외 정책 검사 (최대 대역, 비공인 대역)
- evaluate_scope: allow/deny 규칙 판정 (deny 우선)
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# IANA special-purpose 대역 중 인터넷에서 라우팅되지 않거나 스캔하면 안 되는 대역.
# (ipaddress의 is_private/is_global은 버전마다 판정이 조금씩 달라 명시 목록을 쓴다)
NON_PUBLIC_NETWORKS: tuple[tuple[str, str], ...] = (
    ("0.0.0.0/8", "this-network"),
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "shared (CGNAT)"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local (incl. AWS IMDS 169.254.169.254)"),
    ("172.16.0.0/12", "private"),
    ("192.0.0.0/24", "IETF protocol assignments"),
    ("192.0.2.0/24", "documentation (TEST-NET-1)"),
    ("192.88.99.0/24", "6to4 relay anycast"),
    ("192.168.0.0/16", "private"),
    ("198.18.0.0/15", "benchmarking"),
    ("198.51.100.0/24", "documentation (TEST-NET-2)"),
    ("203.0.113.0/24", "documentation (TEST-NET-3)"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("255.255.255.255/32", "broadcast"),
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    ("::ffff:0:0/96", "IPv4-mapped"),
    ("64:ff9b:1::/48", "local-use IPv4/IPv6 translation"),
    ("100::/64", "discard-only"),
    ("2001::/23", "IETF protocol assignments"),
    ("2001:db8::/32", "documentation"),
    ("fc00::/7", "unique-local (private)"),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
)
_NON_PUBLIC = tuple((ipaddress.ip_network(n), label) for n, label in NON_PUBLIC_NETWORKS)


class TargetValidationError(ValueError):
    """사용자에게 그대로 보여줄 수 있는 검증 실패. code는 기계가 읽는 사유."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message

    def as_detail(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


def parse_target(value: str) -> IPNetwork:
    """IP 또는 CIDR 문자열을 정규화된 네트워크로 바꾼다. 단일 IP는 /32, /128이 된다.

    호스트 비트가 켜진 CIDR(예: 1.2.3.4/24)은 의도가 모호하므로 거부한다.
    """
    raw = (value or "").strip()
    if not raw or len(raw) > 64:
        raise TargetValidationError("invalid_format", "IP 또는 CIDR 형식이 아닙니다.")
    try:
        return ipaddress.ip_network(raw, strict=True)
    except ValueError as e:
        if "has host bits set" in str(e):
            net = ipaddress.ip_network(raw, strict=False)
            raise TargetValidationError(
                "host_bits_set", f"'{raw}'에 호스트 비트가 켜져 있습니다. '{net}'을(를) 의도했다면 그렇게 입력하세요."
            ) from e
        raise TargetValidationError("invalid_format", f"'{raw}'은(는) 올바른 IP 또는 CIDR이 아닙니다.") from e


def non_public_reason(net: IPNetwork) -> str | None:
    """대상이 비공인 대역과 겹치면 그 대역 설명을, 아니면 None."""
    for special, label in _NON_PUBLIC:
        if special.version == net.version and net.overlaps(special):
            return f"{special} ({label})"
    return None


def validate_target(net: IPNetwork, *, max_ipv4_prefix: int, max_ipv6_prefix: int, allow_private: bool) -> None:
    limit = max_ipv4_prefix if net.version == 4 else max_ipv6_prefix
    if net.prefixlen < limit:
        raise TargetValidationError(
            "range_too_large",
            f"대역이 너무 큽니다: /{net.prefixlen}. IPv{net.version}은 /{limit}보다 작은 대역만 허용됩니다. 나눠서 등록하세요.",
        )
    if not allow_private:
        reason = non_public_reason(net)
        if reason:
            raise TargetValidationError("non_public_range", f"{net}은(는) 비공인/예약 대역 {reason}과 겹칩니다. 스캔할 수 없습니다.")


@dataclass(frozen=True)
class ScopeRule:
    cidr: IPNetwork
    type: str  # "allow" | "deny"
    id: int | None = None


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    code: str
    message: str

    def as_detail(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


def evaluate_scope(net: IPNetwork, rules: Iterable[ScopeRule]) -> ScopeDecision:
    """deny 우선. 대상 전체가 allow 규칙들의 합집합 안에 있어야 허용한다."""
    rules = list(rules)
    for r in rules:
        if r.type == "deny" and r.cidr.version == net.version and net.overlaps(r.cidr):
            return ScopeDecision(False, "scope_denied", f"{net}은(는) 차단 규칙 {r.cidr}과 겹칩니다.")

    allows = [r.cidr for r in rules if r.type == "allow" and r.cidr.version == net.version]
    if not allows:
        return ScopeDecision(False, "scope_not_allowed", f"{net}을(를) 포함하는 허용(allow) 스코프가 없습니다.")
    for covering in ipaddress.collapse_addresses(allows):  # type: ignore[type-var]
        if net.subnet_of(covering):  # type: ignore[arg-type]
            return ScopeDecision(True, "ok", f"{net}은(는) 허용 스코프 {covering} 안에 있습니다.")
    return ScopeDecision(False, "scope_not_allowed", f"{net}이(가) 허용 스코프 밖에 있거나 일부만 포함됩니다.")


def ip_allowed(ip: IPAddress, rules: Iterable[ScopeRule]) -> bool:
    """Worker 2차 검사: 개별 IP 단위 판정."""
    return evaluate_scope(ipaddress.ip_network(ip), rules).allowed


def expand(net: IPNetwork) -> Iterator[IPAddress]:
    """스캔 대상 IP 목록. /31, /32(/127, /128) 외에는 네트워크/브로드캐스트 주소를 제외한다."""
    if net.num_addresses <= 2:
        yield from net
    else:
        yield from net.hosts()
