import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { authProvider } from "../auth/provider";
import { api, unwrap } from "./client";
import type { ScanProgressMessage } from "./types";

export const TERMINAL = new Set(["succeeded", "partial", "failed", "cancelled"]);
export const STAGES = ["scope", "naabu", "nmap", "httpx", "tlsx", "nuclei", "rules", "persist"] as const;
export const STAGE_LABEL: Record<string, string> = {
  scope: "스코프 확인",
  naabu: "포트 탐색 (naabu)",
  nmap: "서비스 식별 (nmap)",
  httpx: "웹 탐색 (httpx)",
  tlsx: "TLS/인증서 (tlsx)",
  nuclei: "취약점 템플릿 (nuclei)",
  rules: "규칙 평가",
  persist: "저장/위험 점수",
};

export function useScanSettings() {
  return useQuery({ queryKey: ["settings", "scan"], queryFn: () => unwrap(api.GET("/api/v1/settings/scan")), staleTime: 60_000 });
}

export function useScopeRules() {
  return useQuery({ queryKey: ["scope"], queryFn: () => unwrap(api.GET("/api/v1/scope")) });
}

type StreamState = { message: ScanProgressMessage | null; connected: boolean; error: string | null };

/**
 * 스캔 진행률 WebSocket. 브라우저 WebSocket은 헤더를 못 붙이므로 연결 직후 {"token"} 메시지로 인증한다
 * (URL 쿼리에 토큰을 넣지 않는다). 서버는 상태가 바뀔 때만 보내고, 종료 상태면 1000으로 닫는다.
 */
export function useScanStream(scanId: number | null, enabled = true): StreamState {
  const qc = useQueryClient();
  const [state, setState] = useState<StreamState>({ message: null, connected: false, error: null });

  useEffect(() => {
    if (scanId == null || !enabled) return;
    let closedByUs = false;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let ws: WebSocket | null = null;
    let attempts = 0;

    const connect = () => {
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${window.location.host}/api/v1/ws/scans/${scanId}`);
      ws.onopen = () => {
        const hello = authProvider.websocketHello();
        if (hello) ws?.send(hello);
        attempts = 0;
        setState((s) => ({ ...s, connected: true, error: null }));
      };
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data) as ScanProgressMessage;
        setState((s) => ({ ...s, message: msg }));
        qc.setQueryData(["scan", scanId], (old: unknown) => (old ? { ...(old as object), status: msg.status, progress: msg.progress } : old));
        if (TERMINAL.has(msg.status)) {
          // 최종 결과(통계, 오류)와 연관 화면을 새로 가져온다
          for (const key of [["scan", scanId], ["scans"], ["overview"], ["hosts"], ["findings"]]) qc.invalidateQueries({ queryKey: key });
        }
      };
      ws.onclose = (ev) => {
        setState((s) => ({ ...s, connected: false }));
        if (closedByUs || ev.code === 1000) return;
        if (ev.code === 1008) {
          setState((s) => ({ ...s, error: ev.reason === "unauthorized" ? "인증 실패" : "스캔을 찾을 수 없습니다" }));
          return;
        }
        // 네트워크 끊김: 점진적으로 재연결
        attempts += 1;
        setState((s) => ({ ...s, error: "연결이 끊겼습니다. 재연결 중…" }));
        retry = setTimeout(connect, Math.min(10_000, 1000 * 2 ** attempts));
      };
    };
    connect();
    return () => {
      closedByUs = true;
      clearTimeout(retry);
      ws?.close();
    };
  }, [scanId, enabled, qc]);

  return state;
}
