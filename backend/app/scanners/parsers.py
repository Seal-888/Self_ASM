"""도구 출력 → 정규화된 결과. 순수 함수라 fixture로 테스트한다.

도구가 내는 값은 신뢰하지 않는다: IP는 다시 파싱하고, 포트 범위를 확인하고, 문자열 길이를 자른다.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import xml.etree.ElementTree as ET  # noqa: S405 - 입력은 우리가 실행한 nmap의 -oX 출력
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from app.scanners.base import (
    CertificateInfo,
    FindingInfo,
    IPAddress,
    OpenPort,
    ServiceInfo,
    WebEndpointInfo,
)

log = logging.getLogger(__name__)
_MAX_STR = 500


def _clip(v: Any, n: int = _MAX_STR) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    return s[:n] if s else None


def _ip(v: Any) -> IPAddress | None:
    try:
        return ipaddress.ip_address(str(v).strip())
    except ValueError:
        return None


def _port(v: Any) -> int | None:
    if isinstance(v, dict):  # 구버전 naabu: {"Port": 80, ...}
        v = v.get("Port") or v.get("port")
    try:
        p = int(v)
    except (TypeError, ValueError):
        return None
    return p if 0 < p < 65536 else None


def _jsonl(text: str) -> Iterator[dict[str, Any]]:
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            log.warning("skip malformed json line: %.120s", line)
            continue
        if isinstance(obj, dict):
            yield obj


def _dt(v: Any) -> datetime | None:
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


# ── naabu ────────────────────────────────────────────────


def parse_naabu(text: str) -> list[OpenPort]:
    seen: set[OpenPort] = set()
    for obj in _jsonl(text):
        ip, port = _ip(obj.get("ip")), _port(obj.get("port"))
        if ip and port:
            seen.add(OpenPort(ip=ip, port=port, protocol=str(obj.get("protocol") or "tcp")[:8]))
    return sorted(seen, key=lambda p: (p.ip.version, int(p.ip), p.port))


# ── nmap (-oX) ───────────────────────────────────────────


def parse_nmap_xml(text: str) -> list[ServiceInfo]:
    if not text.strip():
        return []
    root = ET.fromstring(text)  # noqa: S314
    out: list[ServiceInfo] = []
    for host in root.iter("host"):
        addr = next((a.get("addr") for a in host.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        ip = _ip(addr)
        if ip is None:
            continue
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            p = _port(port.get("portid"))
            if p is None:
                continue
            svc = port.find("service")
            extra = svc.get("extrainfo") if svc is not None else None
            version = svc.get("version") if svc is not None else None
            out.append(
                ServiceInfo(
                    ip=ip,
                    port=p,
                    protocol=port.get("protocol", "tcp")[:8],
                    service=_clip(svc.get("name"), 100) if svc is not None else None,
                    product=_clip(svc.get("product"), 200) if svc is not None else None,
                    version=_clip(" ".join(x for x in (version, f"({extra})" if extra else None) if x), 200),
                    tunnel=_clip(svc.get("tunnel"), 16) if svc is not None else None,
                )
            )
    return out


# ── httpx ────────────────────────────────────────────────


def parse_httpx(text: str) -> list[WebEndpointInfo]:
    by_key: dict[tuple[IPAddress, int, str], WebEndpointInfo] = {}
    for obj in _jsonl(text):
        if obj.get("failed"):
            continue
        url = _clip(obj.get("url"), 2000)
        if not url:
            continue
        parts = urlsplit(url)
        ip = _ip(obj.get("host")) or _ip(parts.hostname)
        port = _port(obj.get("port")) or parts.port or (443 if parts.scheme == "https" else 80)
        if ip is None or parts.scheme not in ("http", "https"):
            continue
        tech = obj.get("tech") or []
        by_key[(ip, port, parts.scheme)] = WebEndpointInfo(
            ip=ip,
            port=port,
            url=url,
            scheme=parts.scheme,
            status_code=obj.get("status_code") if isinstance(obj.get("status_code"), int) else None,
            title=_clip(obj.get("title")),
            server=_clip(obj.get("webserver"), 255),
            technologies=[str(t)[:100] for t in tech if t][:50] if isinstance(tech, list) else [],
        )
    # -no-fallback은 같은 포트를 http/https 둘 다 시도한다. https가 되는 포트의 http 응답
    # (대개 "plain HTTP request was sent to HTTPS port" 400)은 노이즈이므로 버린다.
    result = []
    for (ip, port, scheme), ep in by_key.items():
        if scheme == "http" and (ip, port, "https") in by_key:
            continue
        result.append(ep)
    return sorted(result, key=lambda e: (int(e.ip), e.port, e.url))


# ── tlsx ─────────────────────────────────────────────────


def parse_tlsx(text: str, *, now: datetime | None = None) -> list[CertificateInfo]:
    now = now or datetime.now(UTC)
    out: list[CertificateInfo] = []
    for obj in _jsonl(text):
        if obj.get("probe_status") is False:
            continue
        ip, port = _ip(obj.get("ip") or obj.get("host")), _port(obj.get("port"))
        fp = (obj.get("fingerprint_hash") or {}).get("sha256")
        if ip is None or port is None or not fp:
            continue
        not_after = _dt(obj.get("not_after"))
        versions = obj.get("version_enum") or ([obj["tls_version"]] if obj.get("tls_version") else [])
        out.append(
            CertificateInfo(
                ip=ip,
                port=port,
                fingerprint_sha256=str(fp).lower()[:64],
                subject=_clip(obj.get("subject_dn")),
                sans=[str(s)[:255] for s in (obj.get("subject_an") or [])][:100],
                issuer=_clip(obj.get("issuer_dn")),
                not_before=_dt(obj.get("not_before")),
                not_after=not_after,
                tls_versions=sorted({str(v).lower()[:16] for v in versions}),
                ciphers=[str(obj["cipher"])[:128]] if obj.get("cipher") else [],
                self_signed=bool(obj.get("self_signed")),
                expired=bool(obj.get("expired")) or (not_after is not None and not_after < now),
            )
        )
    return out


# ── nuclei ───────────────────────────────────────────────


def parse_nuclei(text: str, *, keep_info_tags: set[str]) -> list[FindingInfo]:
    out: list[FindingInfo] = []
    for obj in _jsonl(text):
        info = obj.get("info") or {}
        severity = str(info.get("severity") or "info").lower()
        if severity not in ("critical", "high", "medium", "low", "info"):
            severity = "info"
        tags = [str(t).lower() for t in (info.get("tags") or []) if t] if isinstance(info.get("tags"), list) else []
        if severity == "info" and not keep_info_tags.intersection(tags):
            continue
        matched = str(obj.get("matched-at") or obj.get("host") or "")
        ip = _ip(obj.get("ip")) or _ip(urlsplit(matched if "://" in matched else f"//{matched}").hostname)
        if ip is None:
            continue
        port = _port(obj.get("port")) or urlsplit(matched if "://" in matched else f"//{matched}").port
        template_id = str(obj.get("template-id") or "unknown")[:150]
        matcher = _clip(obj.get("matcher-name"), 100)
        title = _clip(info.get("name"), 280) or template_id
        out.append(
            FindingInfo(
                ip=ip,
                port=port,
                source="nuclei",
                rule_id=template_id,
                # 한 템플릿이 매처별로 여러 결과를 낸다 (예: weak-cipher-suites의 tls-1.0, tls-1.1)
                title=f"{title} ({matcher})" if matcher else title,
                severity=severity,
                evidence={
                    "matched_at": matched[:2000],
                    "matcher_name": _clip(obj.get("matcher-name"), 200),
                    "extracted_results": [str(x)[:300] for x in (obj.get("extracted-results") or [])][:20],
                    "tags": tags[:30],
                    "type": _clip(obj.get("type"), 20),
                    "description": _clip(info.get("description"), 1000),
                    "reference": [str(x)[:300] for x in (info.get("reference") or [])][:10]
                    if isinstance(info.get("reference"), list)
                    else [],
                },
                dedupe_key=f"{matched[:500]}|{matcher or ''}",
            )
        )
    return out
