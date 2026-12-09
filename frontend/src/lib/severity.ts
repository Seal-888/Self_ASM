// 심각도 색상은 이 파일 한 곳에서만 정의한다 (배지, 차트, 위험 점수 막대가 모두 여기서 가져간다).
// 다크 표면(#0f172a) 기준으로 명도 대역·채도·대비·인접 색 구분(색각 이상 포함)을 검증한 값이다.
// 색 구분이 경계값(CVD ΔE 6.3)이라 심각도는 항상 텍스트 라벨과 함께 표시한다.

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#db2777",
  high: "#f0602a",
  medium: "#a16207",
  low: "#0d9488",
  info: "#7c6fc4",
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export function isSeverity(s: string | null | undefined): s is Severity {
  return !!s && (SEVERITIES as readonly string[]).includes(s);
}

/** 위험 점수(0~100) → 대응하는 심각도 색 */
export function riskSeverity(score: number): Severity {
  if (score >= 40) return "critical";
  if (score >= 20) return "high";
  if (score >= 8) return "medium";
  if (score > 0) return "low";
  return "info";
}
