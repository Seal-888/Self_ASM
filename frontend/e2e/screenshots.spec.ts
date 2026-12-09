// 주요 화면 스크린샷 → docs/screenshots/. main-flow 다음에 실행되어 실제 스캔 결과가 담긴다.
import { expect, test } from "@playwright/test";
import path from "node:path";
import { LAB_TARGET, login } from "./helpers";

const OUT = path.resolve(import.meta.dirname, "../../docs/screenshots");
test.use({ deviceScaleFactor: 2 });

const shot = (name: string) => path.join(OUT, `${name}.png`);

test("주요 화면 스크린샷", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("button", { name: "SSO로 로그인" })).toBeVisible();
  await page.screenshot({ path: shot("01-login") });

  await login(page);
  await expect(page.getByTestId("severity-chart")).toBeVisible();
  await page.waitForTimeout(500);
  await page.screenshot({ path: shot("02-overview"), fullPage: true });

  await page.goto("/targets");
  await expect(page.getByTestId(`target-row-${LAB_TARGET}`)).toBeVisible();
  await page.getByLabel("IP 또는 CIDR").fill("172.30.0.1/29");
  await page.getByRole("button", { name: "등록" }).click();
  await page.screenshot({ path: shot("03-targets"), fullPage: true });

  // 진행 중 화면: standard 스캔을 시작해 몇 단계 진행을 찍고 취소한다
  await page.goto("/targets");
  const row = page.getByTestId(`target-row-${LAB_TARGET}`);
  await row.getByLabel(`${LAB_TARGET} 스캔 프로파일`).selectOption("standard");
  await row.getByRole("button", { name: "스캔 실행" }).click();
  await expect(page.locator('[data-stage="nmap"][data-status="done"]')).toBeVisible({ timeout: 120_000 });
  await page.screenshot({ path: shot("04-scan-running"), fullPage: true });
  await page.goto("/scans");
  await expect(page.locator("[role=progressbar]").first()).toBeVisible();
  await page.screenshot({ path: shot("05-scans"), fullPage: true });
  await page.locator(`[data-testid^="scan-row-"]`).first().getByRole("button", { name: "취소" }).click();
  await expect(page.getByText("취소됨").first()).toBeVisible({ timeout: 30_000 });

  await page.goto("/assets");
  await expect(page.getByTestId("host-row-172.30.0.12")).toBeVisible();
  await page.screenshot({ path: shot("06-assets"), fullPage: true });
  await page.getByTestId("host-row-172.30.0.10").click();
  await expect(page.getByTestId("cert-443")).toBeVisible();
  await page.screenshot({ path: shot("07-asset-detail"), fullPage: true });

  await page.goto("/findings");
  await expect(page.getByTestId("finding-row-exposed-database")).toBeVisible();
  await page.screenshot({ path: shot("08-findings"), fullPage: true });
  // Phase 4부터 Prowler 결과가 많아 첫 페이지에 없을 수 있으므로 호스트로 좁혀서 연다
  await page.goto("/findings?ip=172.30.0.10");
  await page.getByTestId("finding-row-weak-tls-version").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.screenshot({ path: shot("09-finding-detail") });
  await page.keyboard.press("Escape");

  await page.goto("/changes");
  await expect(page.getByTestId("change-timeline")).toBeVisible();
  await page.screenshot({ path: shot("11-changes"), fullPage: true });

  // 가장 최근 변화가 있는 스캔 상세: 이번 스캔의 변화 + 요약 리포트 카드
  await page.getByTestId("change-timeline").getByRole("link", { name: /스캔 #/ }).first().click();
  await expect(page.getByTestId("report-status")).toHaveText("PDF 준비됨", { timeout: 60_000 });
  await page.screenshot({ path: shot("12-scan-diff-report"), fullPage: true });
  await page.getByRole("button", { name: "HTML 미리보기" }).click();
  await expect(page.frameLocator('[data-testid="report-preview"]').getByRole("heading", { name: /스캔 요약 리포트/ })).toBeVisible();
  await page.screenshot({ path: shot("13-report-preview") });
  await page.keyboard.press("Escape");

  await page.goto("/targets");
  await page.getByTestId(`schedule-${LAB_TARGET}`).getByRole("button", { name: /설정|\*/ }).click();
  await expect(page.getByTestId("schedule-preview")).toBeVisible();
  await page.screenshot({ path: shot("14-schedule") });
  await page.keyboard.press("Escape");

  await page.goto("/settings");
  await expect(page.getByLabel("naabu 초당 패킷 수")).toBeVisible();
  await page.screenshot({ path: shot("10-settings"), fullPage: true });
});
