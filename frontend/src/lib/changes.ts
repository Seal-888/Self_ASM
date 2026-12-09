import type { Change } from "../api/types";

export const CHANGE_TYPES = ["new_host", "new_port", "closed_port", "new_finding", "resolved_finding", "version_changed"] as const;

export const CHANGE_LABEL: Record<string, string> = {
  new_host: "새 노출 호스트",
  new_port: "새 포트",
  closed_port: "닫힌 포트",
  new_finding: "새 Finding",
  resolved_finding: "해결된 Finding",
  version_changed: "버전 변경",
};

/** 타임라인 점 색/기호. 늘어난 노출은 붉은 계열, 줄어든 노출은 초록, 정보성 변화는 회색. */
export const CHANGE_TONE: Record<string, { dot: string; mark: string }> = {
  new_host: { dot: "bg-rose-400", mark: "+" },
  new_port: { dot: "bg-rose-400", mark: "+" },
  new_finding: { dot: "bg-rose-400", mark: "!" },
  closed_port: { dot: "bg-emerald-400", mark: "−" },
  resolved_finding: { dot: "bg-emerald-400", mark: "✓" },
  version_changed: { dot: "bg-slate-400", mark: "~" },
};

type Detail = Record<string, string | number | boolean | null | undefined>;

export function changeDetail(c: Change): Detail {
  return c.detail as Detail;
}

export function isBaseline(c: Change): boolean {
  return changeDetail(c).baseline === true;
}

export function describeChange(c: Change): string {
  const d = changeDetail(c);
  const where = d.port ? `${d.ip}:${d.port}` : String(d.ip ?? "");
  switch (c.change_type) {
    case "new_host":
      return `${d.ip} 노출`;
    case "new_port":
      return `${where} 열림${d.service ? ` (${d.service})` : ""}`;
    case "closed_port":
      return `${where} 닫힘`;
    case "new_finding":
      return `${where} · ${d.title ?? ""}`;
    case "resolved_finding":
      return `${where} · ${d.title ?? ""} (${d.reason === "port_closed" ? "포트 닫힘" : "더 이상 탐지되지 않음"})`;
    case "version_changed":
      return `${where} ${d.before} → ${d.after}`;
    default:
      return where;
  }
}
