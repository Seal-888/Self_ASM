// API 클라이언트. 인증 방식은 이 모듈 안에만 둔다 (Phase 5에서 OIDC로 교체할 지점).

const TOKEN_KEY = "asm.token";

export const auth = {
  getToken: () => sessionStorage.getItem(TOKEN_KEY),
  setToken: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = auth.getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");

  const res = await fetch(path, { ...init, headers });
  if (res.status === 401) auth.clear();
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new ApiError(res.status, body.detail ?? res.statusText);
  }
  return res.json() as Promise<T>;
}

export type Principal = { subject: string; roles: string[]; auth_method: string };
export type Health = { status: string };
