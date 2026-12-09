import { expect, type APIRequestContext, type Page } from "@playwright/test";

export const TOKEN = process.env.E2E_ADMIN_TOKEN ?? "";
export const LAB_SCOPE = "172.30.0.0/24";
export const LAB_TARGET = "172.30.0.8/29";

if (!TOKEN) throw new Error("E2E_ADMIN_TOKEN 환경 변수가 필요합니다 (.env의 ADMIN_TOKEN)");

const auth = { Authorization: `Bearer ${TOKEN}` };

/** 이전 실행이 남긴 랩 스코프/대상을 지워 같은 흐름을 반복 실행할 수 있게 한다. */
export async function resetLab(request: APIRequestContext) {
  // 랩 대상에 진행 중인 스캔이 있으면 취소하고 끝날 때까지 기다린다 (대상 삭제는 진행 중 스캔이 있으면 409)
  for (let i = 0; i < 60; i++) {
    const scans = await (await request.get("/api/v1/scans?limit=200", { headers: auth })).json();
    const active = scans.items.filter((s: { status: string; target_value: string }) => ["queued", "running"].includes(s.status) && s.target_value === LAB_TARGET);
    if (active.length === 0) break;
    for (const s of active) await request.post(`/api/v1/scans/${s.id}/cancel`, { headers: auth });
    await new Promise((r) => setTimeout(r, 2000));
  }
  const targets = await (await request.get("/api/v1/targets?limit=500", { headers: auth })).json();
  for (const t of targets.items) if (t.value === LAB_TARGET) await request.delete(`/api/v1/targets/${t.id}`, { headers: auth });
  const rules = await (await request.get("/api/v1/scope", { headers: auth })).json();
  for (const r of rules) if (r.cidr === LAB_SCOPE) await request.delete(`/api/v1/scope/${r.id}`, { headers: auth });
  const findings = await (await request.get("/api/v1/findings?rule_id=exposed-database&limit=500", { headers: auth })).json();
  for (const f of findings.items)
    if (f.status !== "open") await request.patch(`/api/v1/findings/${f.id}`, { headers: auth, data: { status: "open", note: null } });
}

/** break-glass 토큰 로그인 (Phase 1~4 시나리오용). SSO가 켜져 있으면 '비상 접근'을 펼친다. */
export async function login(page: Page) {
  await page.goto("/");
  const sso = page.getByRole("button", { name: "SSO로 로그인" });
  const token = page.getByLabel("비상 접근 토큰");
  await expect(sso.or(token).first()).toBeVisible();
  if (await sso.isVisible()) await page.getByRole("button", { name: /비상 접근/ }).click();
  await token.fill(TOKEN);
  await page.getByRole("button", { name: "토큰으로 로그인" }).click();
  await expect(page.getByRole("navigation", { name: "주 메뉴" })).toBeVisible();
}

export const LAB_PASSWORD = process.env.E2E_LAB_PASSWORD ?? "";

/** Keycloak(랩 realm) 사용자로 SSO 로그인. 로그인 후 앱으로 돌아올 때까지 기다린다. */
export async function ssoLogin(page: Page, username: string) {
  if (!LAB_PASSWORD) throw new Error("E2E_LAB_PASSWORD 환경 변수가 필요합니다 (.env의 KEYCLOAK_LAB_USER_PASSWORD)");
  await page.goto("/");
  await page.getByRole("button", { name: "SSO로 로그인" }).click();
  await page.waitForURL(/\/idp\/realms\/asm\//);
  await page.locator("#username").fill(username);
  await page.locator("#password").fill(LAB_PASSWORD);
  await page.locator("#kc-login").click();
  await page.waitForURL((u) => !u.pathname.startsWith("/idp/") && !u.pathname.startsWith("/auth/"));
}

export async function nav(page: Page, name: string) {
  await page.getByRole("navigation", { name: "주 메뉴" }).getByRole("link", { name }).click();
  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
}
