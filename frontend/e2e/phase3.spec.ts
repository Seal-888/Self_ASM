// Phase 3: 리포트(HTML/PDF), 재스캔 diff → Changes 타임라인, 정기 스캔 설정, CSV 내보내기.
// main-flow 다음에 실행된다 (랩 대상과 첫 quick 스캔이 있는 상태).
// 재스캔 diff를 만들려고 랩 Redis 컨테이너를 잠시 멈춘다 (docker CLI 필요, 끝나면 다시 켠다).
import { expect, test, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { LAB_TARGET, login, nav } from "./helpers";

const REDIS = process.env.E2E_LAB_REDIS_CONTAINER ?? "aws-asm-lab-redis-1";
const docker = (...args: string[]) => execFileSync("docker", args, { stdio: "ignore" });

async function quickScan(page: Page): Promise<string> {
  await page.goto("/targets");
  const row = page.getByTestId(`target-row-${LAB_TARGET}`);
  await row.getByLabel(`${LAB_TARGET} 스캔 프로파일`).selectOption("quick");
  await row.getByRole("button", { name: "스캔 실행" }).click();
  await expect(page).toHaveURL(/\/scans\/\d+$/);
  await expect(page.locator('[data-stage="persist"][data-status="done"]')).toBeVisible({ timeout: 4 * 60_000 });
  return page.url();
}

test("리포트 → 재스캔 diff → Changes → 정기 스캔 → CSV", async ({ page }) => {
  await login(page);

  await test.step("스캔 상세: PDF 리포트 생성 → HTML 미리보기 → PDF 다운로드", async () => {
    await page.goto("/scans");
    await page.locator('[data-testid^="scan-row-"]').first().click();
    await expect(page.getByTestId("report-status")).toHaveText("PDF 준비됨", { timeout: 60_000 });
    await page.getByRole("button", { name: "HTML 미리보기" }).click();
    const frame = page.frameLocator('[data-testid="report-preview"]');
    await expect(frame.getByRole("heading", { name: /스캔 요약 리포트/ })).toBeVisible();
    await expect(frame.getByText("데이터베이스/캐시 서비스가 인터넷에 노출됨").first()).toBeVisible();
    await page.keyboard.press("Escape");
    const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "PDF 다운로드" }).click()]);
    expect(download.suggestedFilename()).toMatch(/^asm-scan-\d+-report\.pdf$/);
    expect(readFileSync(await download.path()).subarray(0, 4).toString()).toBe("%PDF");
  });

  await test.step("Redis를 멈추고 재스캔 → 닫힌 포트·해결된 Finding 기록", async () => {
    docker("stop", REDIS);
    try {
      await quickScan(page);
    } finally {
      docker("start", REDIS);
    }
    const changes = page.getByTestId("scan-changes");
    await expect(changes.getByTestId("change-closed_port")).toContainText("172.30.0.12:6379 닫힘");
    await expect(changes.getByTestId("change-resolved_finding")).toContainText("포트 닫힘");
  });

  await test.step("Changes 타임라인: 기준선 숨기기 + 유형 필터", async () => {
    await nav(page, "Changes");
    const timeline = page.getByTestId("change-timeline");
    await expect(timeline.getByText("기준선").first()).toBeVisible();
    await page.getByLabel("첫 스캔(기준선) 숨기기").check();
    await expect(page).toHaveURL(/baseline=0/);
    await expect(timeline.getByText("기준선")).toHaveCount(0);
    await expect(timeline.getByTestId("change-closed_port").first()).toBeVisible();
    await page.getByRole("button", { name: "해결된 Finding" }).click();
    await expect(page).toHaveURL(/type=resolved_finding/);
    await expect(timeline.getByTestId("change-closed_port")).toHaveCount(0);
    await expect(timeline.getByTestId("change-resolved_finding").first()).toContainText("6379");
  });

  await test.step("Redis 복구 후 재스캔 → 새 포트·새 Finding", async () => {
    await quickScan(page);
    await expect(page.getByTestId("scan-changes").getByTestId("change-new_port")).toContainText("172.30.0.12:6379");
  });

  await test.step("Targets: 정기 스캔 설정 (cron 검증·미리보기) → 끄기", async () => {
    await nav(page, "Targets");
    const cell = page.getByTestId(`schedule-${LAB_TARGET}`);
    await cell.getByRole("button", { name: /설정|\*/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel(/cron/).fill("*/5 * * * *");
    await expect(dialog.getByRole("alert")).toContainText("1시간");
    await expect(dialog.getByRole("button", { name: "저장" })).toBeDisabled();
    await dialog.getByRole("button", { name: "평일 09:00" }).click();
    await expect(dialog.getByTestId("schedule-preview").locator("li")).toHaveCount(5);
    await dialog.getByLabel("프로파일").selectOption("quick");
    await dialog.getByRole("button", { name: "저장" }).click();
    await expect(dialog).toBeHidden();
    const toggle = cell.getByRole("switch");
    await expect(toggle).toHaveAttribute("aria-checked", "true");
    await expect(cell).toContainText("0 9 * * 1-5");
    await expect(cell).toContainText("다음 실행");
    await toggle.click();
    await expect(toggle).toHaveAttribute("aria-checked", "false");
  });

  await test.step("Findings/Assets CSV 내보내기 (현재 필터 적용)", async () => {
    await page.goto("/findings?severity=critical");
    const [csv] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: /CSV 내보내기/ }).click()]);
    expect(csv.suggestedFilename()).toMatch(/^asm-findings-.*\.csv$/);
    const text = readFileSync(await csv.path(), "utf-8").replace(/^﻿/, "");
    const lines = text.trim().split(/\r?\n/);
    expect(lines[0]).toContain("severity");
    expect(lines.slice(1).every((l) => l.includes(",critical,"))).toBe(true);

    await nav(page, "Assets");
    const [hosts] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: /CSV 내보내기/ }).click()]);
    expect(readFileSync(await hosts.path(), "utf-8")).toContain("172.30.0.12");
  });
});
