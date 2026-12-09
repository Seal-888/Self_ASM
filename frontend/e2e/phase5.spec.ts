// Phase 5: 실제 Keycloak(docker compose --profile keycloak)으로 SSO 로그인 → 역할·팀 지정 → 팀 스코프 격리 → 감사 로그.
// phase4 다음에 실행된다: 랩 호스트 172.30.0.10(TLS 약함), .11(HTTP), .12(Redis)가 스캔된 상태.
// 팀 lab-web의 allow 규칙은 172.30.0.10/31 → 팀 사용자는 .10, .11만 보고 .12(Redis)는 못 본다.
import { expect, test, type APIRequestContext, type Browser, type Page } from "@playwright/test";
import path from "node:path";
import { nav, ssoLogin, TOKEN } from "./helpers";

const OUT = path.resolve(import.meta.dirname, "../../docs/screenshots");
const shot = (name: string) => path.join(OUT, `${name}.png`);
const auth = { Authorization: `Bearer ${TOKEN}` };
const TEAM = "lab-web";
const TEAM_NET = "172.30.0.10/31";
const USERS = { admin: "asm-admin", operator: "asm-operator", viewer: "asm-viewer", newbie: "asm-newbie" } as const;
const EMAIL = { operator: "operator@asm.local", viewer: "viewer@asm.local", newbie: "newbie@asm.local" } as const;

/** 이전 실행이 남긴 팀·규칙·대상·역할을 지운다 (break-glass 토큰으로 API 호출). */
async function reset(request: APIRequestContext) {
  for (let i = 0; i < 60; i++) {
    const scans = await (await request.get("/api/v1/scans?limit=200", { headers: auth })).json();
    const active = scans.items.filter((s: { status: string; target_value: string }) => ["queued", "running"].includes(s.status) && s.target_value === TEAM_NET);
    if (active.length === 0) break;
    for (const s of active) await request.post(`/api/v1/scans/${s.id}/cancel`, { headers: auth });
    await new Promise((r) => setTimeout(r, 2000));
  }
  const targets = await (await request.get("/api/v1/targets?limit=500", { headers: auth })).json();
  for (const t of targets.items) if (t.value === TEAM_NET) expect((await request.delete(`/api/v1/targets/${t.id}`, { headers: auth })).status()).toBe(204);
  const teams = await (await request.get("/api/v1/teams", { headers: auth })).json();
  const team = teams.find((t: { name: string }) => t.name === TEAM);
  if (team) {
    const rules = await (await request.get("/api/v1/scope", { headers: auth })).json();
    for (const r of rules) if (r.owner_team_id === team.id) await request.delete(`/api/v1/scope/${r.id}`, { headers: auth });
    expect((await request.delete(`/api/v1/teams/${team.id}`, { headers: auth })).status()).toBe(204);
  }
  const users = await (await request.get("/api/v1/users?limit=500", { headers: auth })).json();
  for (const u of users.items)
    if (Object.values(EMAIL).includes(u.email)) await request.patch(`/api/v1/users/${u.id}`, { headers: auth, data: { role: null, team_ids: [], active: true } });
  const findings = await (await request.get("/api/v1/findings?ip=172.30.0.10&rule_id=weak-tls-version", { headers: auth })).json();
  for (const f of findings.items) if (f.status !== "open") await request.patch(`/api/v1/findings/${f.id}`, { headers: auth, data: { status: "open", note: null } });
}

async function newUserPage(browser: Browser): Promise<Page> {
  const ctx = await browser.newContext({ deviceScaleFactor: 2, viewport: { width: 1440, height: 900 } });
  return ctx.newPage();
}

test("SSO 로그인 → 역할·팀 지정 → 팀 스코프 격리 → 감사 로그", async ({ browser, request }) => {
  test.setTimeout(10 * 60_000);
  await reset(request);

  const login = await newUserPage(browser);
  await test.step("로그인 화면: SSO가 기본, 비상 접근은 접어 둔다", async () => {
    await login.goto("/");
    await expect(login.getByRole("button", { name: "SSO로 로그인" })).toBeVisible();
    await expect(login.getByLabel("비상 접근 토큰")).toBeHidden();
    await login.screenshot({ path: shot("18-login-sso") });
    await login.getByRole("button", { name: /비상 접근/ }).click();
    await expect(login.getByLabel("비상 접근 토큰")).toBeVisible();
    await login.context().close();
  });

  const pages: Record<"newbie" | "operator" | "viewer", Page> = {
    newbie: await newUserPage(browser),
    operator: await newUserPage(browser),
    viewer: await newUserPage(browser),
  };
  await test.step("처음 로그인한 사용자는 역할이 없어 아무것도 볼 수 없다", async () => {
    for (const who of ["newbie", "operator", "viewer"] as const) {
      await ssoLogin(pages[who], USERS[who]);
      await expect(pages[who].getByRole("heading", { name: "권한이 없습니다" })).toBeVisible();
    }
    await pages.newbie.screenshot({ path: shot("19-no-access") });
    // UI를 우회해도 API가 막는다
    const token = await pages.newbie.evaluate(() => {
      const k = Object.keys(sessionStorage).find((x) => x.startsWith("oidc.user:"));
      return k ? (JSON.parse(sessionStorage.getItem(k)!) as { access_token: string }).access_token : null;
    });
    expect(token).toBeTruthy();
    expect((await request.get("/api/v1/hosts", { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(403);
    expect((await request.get("/api/v1/me", { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(200);
  });

  const admin = await newUserPage(browser);
  await test.step("관리자(OIDC_INITIAL_ADMINS로 부트스트랩): 팀을 만들고 역할·팀을 지정한다", async () => {
    await ssoLogin(admin, USERS.admin);
    await expect(admin.getByTestId("whoami")).toContainText("관리자");
    await nav(admin, "Users & Teams");
    await admin.getByLabel("팀 이름").fill(TEAM);
    await admin.getByLabel("설명 (선택)").fill("랩 웹 서버 담당");
    await admin.getByRole("button", { name: "팀 만들기" }).click();
    await expect(admin.getByTestId(`team-row-${TEAM}`)).toBeVisible();

    await admin.getByText("승인 대기 (역할 없음)").click();
    for (const [who, role] of [["operator", "operator"], ["viewer", "viewer"]] as const) {
      const row = admin.getByTestId(`user-row-${EMAIL[who]}`);
      await expect(row).toContainText("역할 없음");
      await row.getByRole("button", { name: "편집" }).click();
      const dialog = admin.getByRole("dialog");
      await dialog.getByLabel("역할").selectOption(role);
      await dialog.getByRole("button", { name: TEAM }).click();
      await dialog.getByRole("button", { name: "저장" }).click();
      await expect(dialog).toBeHidden();
    }
    await admin.getByText("승인 대기 (역할 없음)").click();
    await expect(admin.getByTestId(`user-row-${EMAIL.operator}`)).toContainText("운영자");
    await expect(admin.getByTestId(`user-row-${EMAIL.viewer}`)).toContainText(TEAM);
    await expect(admin.getByTestId(`team-row-${TEAM}`)).toContainText("operator@asm.local");
    await admin.screenshot({ path: shot("20-users-teams"), fullPage: true });
  });

  await test.step("관리자: 팀 소유 스코프 규칙과 팀 대상 등록", async () => {
    await nav(admin, "Settings");
    await admin.getByLabel("CIDR").fill(TEAM_NET);
    await admin.getByLabel("소유 팀").selectOption({ label: TEAM });
    await admin.getByLabel("설명 (선택)").fill("lab-web 팀 대역");
    await admin.getByRole("button", { name: "추가" }).click();
    await expect(admin.getByTestId(`scope-row-${TEAM_NET}`)).toContainText(TEAM);
    await nav(admin, "Targets");
    await admin.getByLabel("IP 또는 CIDR").fill(TEAM_NET);
    await admin.getByRole("button", { name: "등록" }).click();
    await expect(admin.getByTestId(`target-row-${TEAM_NET}`)).toBeVisible();
  });

  const viewer = pages.viewer;
  await test.step("조회자: 팀 스코프 안만 보이고, 변경 버튼은 없다", async () => {
    await viewer.goto("/");
    await expect(viewer.getByTestId("whoami")).toContainText("조회자");
    await expect(viewer.getByTestId("whoami")).toContainText(TEAM);
    const menu = viewer.getByRole("navigation", { name: "주 메뉴" });
    await expect(menu.getByRole("link", { name: "AWS" })).toBeHidden();
    await expect(menu.getByRole("link", { name: "Users & Teams" })).toBeHidden();

    await nav(viewer, "Assets");
    await expect(viewer.getByTestId("host-row-172.30.0.10")).toBeVisible();
    await expect(viewer.getByTestId("host-row-172.30.0.11")).toBeVisible();
    await expect(viewer.getByTestId("host-row-172.30.0.12")).toBeHidden(); // 팀 스코프 밖 (Redis)
    await viewer.screenshot({ path: shot("21-viewer-assets"), fullPage: true });

    await nav(viewer, "Targets");
    await expect(viewer.getByTestId(`target-row-${TEAM_NET}`)).toBeVisible();
    await expect(viewer.locator('[data-testid^="target-row-"]')).toHaveCount(1); // 172.30.0.8/29 등 다른 대상은 안 보임
    await expect(viewer.getByLabel("IP 또는 CIDR")).toBeHidden();
    await expect(viewer.getByTestId(`target-row-${TEAM_NET}`).getByRole("button", { name: "스캔 실행" })).toBeDisabled();

    await viewer.goto("/findings?ip=172.30.0.10");
    await viewer.getByTestId("finding-row-weak-tls-version").click();
    await expect(viewer.getByRole("dialog")).toContainText("상태 변경은 운영자 이상");
    await expect(viewer.getByRole("dialog").getByRole("button", { name: "상태 저장" })).toBeHidden();
    await viewer.keyboard.press("Escape");

    await viewer.goto("/aws");
    await expect(viewer.getByText("이 화면을 볼 권한이 없습니다")).toBeVisible();
    await viewer.goto("/assets");
    await expect(viewer.getByTestId("host-row-172.30.0.10")).toBeVisible();
  });

  const operator = pages.operator;
  await test.step("운영자: 팀 대상 스캔 실행·취소, Finding 상태 변경", async () => {
    await operator.goto("/targets");
    await expect(operator.getByTestId("whoami")).toContainText("운영자");
    const row = operator.getByTestId(`target-row-${TEAM_NET}`);
    await row.getByLabel(`${TEAM_NET} 스캔 프로파일`).selectOption("quick");
    await row.getByRole("button", { name: "스캔 실행" }).click();
    await expect(operator).toHaveURL(/\/scans\/\d+$/);
    await operator.getByRole("button", { name: "취소" }).first().click();
    await expect(operator.getByText("취소됨").first()).toBeVisible({ timeout: 60_000 });

    await operator.goto("/findings?ip=172.30.0.10");
    await operator.getByTestId("finding-row-weak-tls-version").click();
    const dialog = operator.getByRole("dialog");
    await dialog.getByText("accepted", { exact: true }).click();
    await dialog.getByLabel("메모").fill("e2e: 랩 TLS 설정은 의도된 약점");
    await dialog.getByRole("button", { name: "상태 저장" }).click();
    await expect(dialog).toBeHidden();
    await expect(operator.getByTestId("finding-row-weak-tls-version")).toContainText("accepted");
    // 운영자는 대상 등록·스코프 변경을 못 한다 (서버도 403)
    await operator.goto("/targets");
    await expect(operator.getByLabel("IP 또는 CIDR")).toBeHidden();
  });

  await test.step("관리자: 감사 로그에서 누가 무엇을 했는지 확인", async () => {
    await nav(admin, "Audit Log");
    await admin.getByLabel("행위").selectOption("user.");
    await expect(admin.getByTestId("audit-row").first()).toContainText("user.");
    await expect(admin.getByTestId("audit-row").filter({ hasText: "user.update" }).first()).toContainText("admin@asm.local");
    await admin.getByLabel("행위").selectOption("scan.");
    const scanRows = admin.getByTestId("audit-row").filter({ hasText: "operator@asm.local" });
    await expect(scanRows.filter({ hasText: "scan.create" }).first()).toBeVisible();
    await expect(scanRows.filter({ hasText: "scan.cancel" }).first()).toBeVisible();
    await admin.getByLabel("행위").selectOption("");
    await admin.getByLabel("사용자 (정확히 일치)").fill("break-glass");
    await admin.getByRole("button", { name: "적용" }).click();
    await expect(admin.getByTestId("audit-row").filter({ hasText: "auth.break_glass" }).first()).toBeVisible();
    await admin.getByLabel("사용자 (정확히 일치)").fill("");
    await admin.getByRole("button", { name: "적용" }).click();
    await admin.getByTestId("audit-row").filter({ hasText: "finding.status" }).first().click();
    await expect(admin.getByRole("dialog")).toContainText("operator@asm.local");
    await admin.keyboard.press("Escape");
    await admin.screenshot({ path: shot("22-audit-log"), fullPage: true });
    const download = admin.waitForEvent("download");
    await admin.getByRole("button", { name: "CSV 내보내기" }).click();
    expect((await download).suggestedFilename()).toMatch(/^asm-audit-.*\.csv$/);
  });

  await test.step("로그아웃하면 IdP 세션도 끝나 다시 로그인해야 한다", async () => {
    await viewer.getByRole("button", { name: "로그아웃" }).click();
    await viewer.waitForURL(/\/login$/);
    await viewer.getByRole("button", { name: "SSO로 로그인" }).click();
    await expect(viewer.locator("#username")).toBeVisible(); // 자동 로그인되지 않음
  });

  // 다음 실행과 스크린샷 시나리오를 위해 Finding 상태를 되돌린다
  const findings = await (await request.get("/api/v1/findings?ip=172.30.0.10&rule_id=weak-tls-version", { headers: auth })).json();
  for (const f of findings.items) await request.patch(`/api/v1/findings/${f.id}`, { headers: auth, data: { status: "open", note: null } });
  for (const p of [admin, operator, viewer, pages.newbie]) await p.context().close();
});
