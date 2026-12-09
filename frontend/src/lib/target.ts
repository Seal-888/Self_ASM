// 클라이언트 측 IP/CIDR 검증. 서버(app/core/scope.py)의 규칙을 미리 보여주기 위한 것일 뿐이고,
// 최종 판단(스코프, 사설 대역 등)은 항상 서버가 한다.

export type ParsedNet = { version: 4 | 6; addr: bigint; prefix: number; text: string };
export type TargetCheck = { ok: true; net: ParsedNet } | { ok: false; code: string; message: string };

function parseV4(s: string): bigint | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p.startsWith("0"))) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = (n << 8n) | BigInt(v);
  }
  return n;
}

function parseV6(s: string): bigint | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.split("::").length > 2) return null;
  let tail4: bigint | null = null;
  // ::ffff:1.2.3.4 형태
  const lastColon = s.lastIndexOf(":");
  if (s.slice(lastColon + 1).includes(".")) {
    tail4 = parseV4(s.slice(lastColon + 1));
    if (tail4 === null) return null;
    s = s.slice(0, lastColon + 1) + "0:0";
  }
  const [head, rest] = s.split("::");
  const h = head ? head.split(":") : [];
  const t = rest !== undefined && rest !== "" ? rest.split(":") : [];
  const groups = rest === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  if (groups.length !== 8 || (rest !== undefined && h.length + t.length > 7)) return null;
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  if (tail4 !== null) n = (n & ~0xffffffffn) | tail4;
  return n;
}

export function parseNet(input: string): TargetCheck {
  const text = input.trim();
  if (!text) return { ok: false, code: "required", message: "IP 또는 CIDR을 입력하세요." };
  const [ip, pfx, extra] = text.split("/");
  if (extra !== undefined) return { ok: false, code: "invalid_format", message: "형식이 올바르지 않습니다." };
  const v4 = parseV4(ip);
  const v6 = v4 === null ? parseV6(ip) : null;
  if (v4 === null && v6 === null) {
    return { ok: false, code: "invalid_format", message: `'${ip}'은(는) 올바른 IPv4/IPv6 주소가 아닙니다.` };
  }
  const version = v4 !== null ? 4 : 6;
  const bits = version === 4 ? 32 : 128;
  let prefix = bits;
  if (pfx !== undefined) {
    if (!/^\d{1,3}$/.test(pfx) || Number(pfx) > bits) {
      return { ok: false, code: "invalid_format", message: `프리픽스는 0~${bits} 사이여야 합니다.` };
    }
    prefix = Number(pfx);
  }
  const addr = (v4 ?? v6)!;
  const hostMask = (1n << BigInt(bits - prefix)) - 1n;
  if ((addr & hostMask) !== 0n) {
    return {
      ok: false,
      code: "host_bits_set",
      message: `호스트 비트가 설정되어 있습니다. 네트워크 주소로 입력하세요 (/${prefix}).`,
    };
  }
  return { ok: true, net: { version, addr, prefix, text } };
}

export type Policy = { max_ipv4_prefix: number; max_ipv6_prefix: number };

/** 스캔 대상 검증: 형식 + 최대 범위(정책) */
export function checkTarget(input: string, policy?: Policy): TargetCheck {
  const r = parseNet(input);
  if (!r.ok || !policy) return r;
  const max = r.net.version === 4 ? policy.max_ipv4_prefix : policy.max_ipv6_prefix;
  if (r.net.prefix < max) {
    return { ok: false, code: "range_too_large", message: `범위가 너무 넓습니다. IPv${r.net.version} /${max} 이하로 나눠 등록하세요.` };
  }
  return r;
}

export function addressCount(net: ParsedNet): string {
  const n = 1n << BigInt((net.version === 4 ? 32 : 128) - net.prefix);
  return n > 1_000_000n ? n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",") : n.toLocaleString();
}
