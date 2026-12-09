import ipaddress

import pytest

from app.core.scope import (
    ScopeRule,
    TargetValidationError,
    evaluate_scope,
    expand,
    ip_allowed,
    parse_target,
    validate_target,
)

N = ipaddress.ip_network
POLICY = {"max_ipv4_prefix": 22, "max_ipv6_prefix": 120, "allow_private": False}


# ── 입력 형식 ──
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.5", "203.0.113.5/32"),
        (" 198.51.100.0/24 ", "198.51.100.0/24"),
        ("2600:1f18::1", "2600:1f18::1/128"),
        ("2600:1f18::/120", "2600:1f18::/120"),
    ],
)
def test_parse_target_normalizes(raw, expected):
    assert str(parse_target(raw)) == expected


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        ("", "invalid_format"),
        ("not-an-ip", "invalid_format"),
        ("1.2.3.4; rm -rf /", "invalid_format"),
        ("$(id)", "invalid_format"),
        ("1.2.3.256", "invalid_format"),
        ("1.2.3.4/33", "invalid_format"),
        ("example.com", "invalid_format"),
        ("1.2.3.4/24", "host_bits_set"),
        ("a" * 100, "invalid_format"),
    ],
)
def test_parse_target_rejects(raw, code):
    with pytest.raises(TargetValidationError) as e:
        parse_target(raw)
    assert e.value.code == code


# ── 정책 ──
def test_max_range_boundary():
    validate_target(N("52.0.0.0/22"), **POLICY)  # /22 허용
    with pytest.raises(TargetValidationError) as e:
        validate_target(N("52.0.0.0/21"), **POLICY)
    assert e.value.code == "range_too_large"


def test_ipv6_max_range():
    validate_target(N("2600:1f18::/120"), **POLICY)
    with pytest.raises(TargetValidationError, match="너무 큽니다"):
        validate_target(N("2600:1f18::/119"), **POLICY)


@pytest.mark.parametrize(
    "net",
    [
        "10.1.2.3/32",  # private
        "172.16.5.0/24",  # private
        "192.168.1.1/32",  # private
        "127.0.0.1/32",  # loopback
        "169.254.169.254/32",  # link-local (AWS IMDS)
        "100.64.0.1/32",  # CGNAT
        "224.0.0.1/32",  # multicast
        "240.0.0.1/32",  # reserved
        "0.0.0.0/32",  # this network
        "192.0.2.0/24",  # documentation
        "::1/128",  # loopback v6
        "fe80::1/128",  # link-local v6
        "fd00::1/128",  # ULA v6
        "ff02::1/128",  # multicast v6
        "::ffff:10.0.0.1/128",  # IPv4-mapped (우회 시도)
    ],
)
def test_non_public_ranges_rejected_by_default(net):
    with pytest.raises(TargetValidationError) as e:
        validate_target(N(net), **POLICY)
    assert e.value.code == "non_public_range"


def test_block_partially_overlapping_private_range():
    # /22 경계에 걸친 192.0.0.0/22 는 192.0.0.0/24(예약) 와 192.0.2.0/24(문서용)를 포함
    with pytest.raises(TargetValidationError):
        validate_target(N("192.0.0.0/22"), **POLICY)


def test_private_allowed_when_configured():
    validate_target(N("10.0.0.0/24"), **{**POLICY, "allow_private": True})


def test_public_range_ok():
    validate_target(N("52.95.110.0/24"), **POLICY)
    validate_target(N("2600:1f18:aaaa::/120"), **POLICY)


# ── 스코프 판정 ──
RULES = [
    ScopeRule(N("52.95.0.0/16"), "allow"),
    ScopeRule(N("52.95.200.0/24"), "deny"),
    ScopeRule(N("3.34.10.0/24"), "allow"),
    ScopeRule(N("3.34.11.0/24"), "allow"),
]


def test_inside_allow():
    assert evaluate_scope(N("52.95.1.0/24"), RULES).allowed


def test_outside_allow():
    d = evaluate_scope(N("18.0.0.1/32"), RULES)
    assert not d.allowed and d.code == "scope_not_allowed"


def test_deny_wins_even_inside_allow():
    d = evaluate_scope(N("52.95.200.7/32"), RULES)
    assert not d.allowed and d.code == "scope_denied"


def test_deny_partial_overlap_rejects_whole_target():
    # 52.95.200.0/24 일부와 겹치는 /22도 거부
    d = evaluate_scope(N("52.95.200.0/22"), RULES)
    assert not d.allowed and d.code == "scope_denied"


def test_adjacent_allows_are_unioned():
    assert evaluate_scope(N("3.34.10.0/23"), RULES).allowed


def test_partially_covered_rejected():
    assert not evaluate_scope(N("3.34.8.0/22"), RULES).allowed


def test_no_rules_means_deny():
    assert not evaluate_scope(N("52.95.1.1/32"), []).allowed


def test_version_mismatch_never_matches():
    assert not evaluate_scope(N("2600:1f18::1/128"), RULES).allowed


def test_ip_level_check_for_worker():
    assert ip_allowed(ipaddress.ip_address("52.95.1.1"), RULES)
    assert not ip_allowed(ipaddress.ip_address("52.95.200.1"), RULES)


# ── 확장 ──
def test_expand_excludes_network_and_broadcast():
    ips = list(expand(N("52.95.1.0/30")))
    assert [str(i) for i in ips] == ["52.95.1.1", "52.95.1.2"]


def test_expand_single_and_pair():
    assert [str(i) for i in expand(N("52.95.1.7/32"))] == ["52.95.1.7"]
    assert len(list(expand(N("52.95.1.6/31")))) == 2
