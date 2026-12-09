// 인증 헤더가 필요한 파일(CSV, PDF, 리포트 HTML)을 받는다. <a href>로는 Authorization 헤더를 못 붙이므로
// fetch → Blob으로 받고, 토큰을 URL 쿼리에 넣지 않는다.
import { authProvider } from "../auth/provider";
import { ApiError, toApiError } from "../api/client";

async function authedFetch(url: string): Promise<Response> {
  const headers = new Headers();
  const h = authProvider.authorizationHeader();
  if (h) headers.set("Authorization", h);
  let r: Response;
  try {
    r = await fetch(url, { headers });
  } catch {
    throw new ApiError(0, "network_error", "서버에 연결할 수 없습니다.");
  }
  if (r.status === 401) authProvider.logout();
  if (!r.ok) throw toApiError(r.status, await r.json().catch(() => undefined));
  return r;
}

function filenameFrom(r: Response, fallback: string): string {
  const m = /filename="?([^";]+)"?/.exec(r.headers.get("Content-Disposition") ?? "");
  return m?.[1] ?? fallback;
}

export async function downloadFile(url: string, fallbackName: string): Promise<void> {
  const r = await authedFetch(url);
  const blob = await r.blob();
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filenameFrom(r, fallbackName);
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(href), 10_000);
}

export async function fetchText(url: string): Promise<string> {
  return (await authedFetch(url)).text();
}

/** 목록 화면의 URL 필터를 내보내기 쿼리로 바꾼다 (페이지 관련 키 제외). */
export function exportQuery(params: URLSearchParams, drop: string[] = []): string {
  const next = new URLSearchParams();
  for (const [k, v] of params) if (!["offset", "limit", "open", ...drop].includes(k)) next.append(k, v);
  const qs = next.toString();
  return qs ? `?${qs}` : "";
}
