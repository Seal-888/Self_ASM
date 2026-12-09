// OpenAPI 스키마(openapi.json → schema.d.ts, `npm run gen:api`)로 타입이 정해지는 API 클라이언트.
import createClient, { type Middleware } from "openapi-fetch";
import { authProvider } from "../auth/provider";
import type { paths } from "./schema";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public fields: Record<string, string> = {},
  ) {
    super(message);
  }
}

const authMiddleware: Middleware = {
  onRequest({ request }) {
    const h = authProvider.authorizationHeader();
    if (h) request.headers.set("Authorization", h);
    return request;
  },
  onResponse({ response }) {
    // 토큰이 만료/폐기되면 로컬 세션만 지우고 로그인 화면으로
    if (response.status === 401) authProvider.reset();
    return response;
  },
};

export const api = createClient<paths>({ baseUrl: "" });
api.use(authMiddleware);

type ValidationItem = { loc?: (string | number)[]; msg?: string };

export function toApiError(status: number, body: unknown): ApiError {
  const detail = (body as { detail?: unknown } | undefined)?.detail;
  if (detail && typeof detail === "object" && !Array.isArray(detail) && "message" in detail) {
    const d = detail as { code?: string; message: string };
    return new ApiError(status, d.code ?? "error", d.message);
  }
  if (Array.isArray(detail)) {
    // FastAPI/Pydantic 검증 오류: 필드별 메시지
    const fields: Record<string, string> = {};
    for (const item of detail as ValidationItem[]) {
      const field = String(item.loc?.[item.loc.length - 1] ?? "body");
      fields[field] = item.msg ?? "invalid";
    }
    const msg = Object.entries(fields)
      .map(([k, v]) => `${k}: ${v}`)
      .join(", ");
    return new ApiError(status, "validation_error", msg, fields);
  }
  if (typeof detail === "string") return new ApiError(status, "error", detail);
  if (status === 401) return new ApiError(status, "unauthorized", "인증이 필요합니다.");
  return new ApiError(status, "http_error", `요청 실패 (HTTP ${status})`);
}

/** openapi-fetch 결과에서 data를 꺼내고, 실패면 ApiError를 던진다. */
export async function unwrap<D>(p: Promise<{ data?: D; error?: unknown; response: Response }>): Promise<D> {
  let r: { data?: D; error?: unknown; response: Response };
  try {
    r = await p;
  } catch {
    throw new ApiError(0, "network_error", "서버에 연결할 수 없습니다.");
  }
  if (!r.response.ok) throw toApiError(r.response.status, r.error);
  return r.data as D;
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}
