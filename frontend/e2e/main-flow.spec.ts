// 주요 흐름: 스코프 등록 → 대상 등록 → 스캔 실행(WebSocket 진행률) → 결과 확인.
// 실제 스캐너(naabu/nmap/httpx/tlsx)가 deploy/lab의 랩 컨테이너(172.30.0.0/24)를 스캔한다.
import { expect, test } from "@playwright/test";
import { LAB_SCOPE, LAB_TARGET, login, nav, resetLab } from "./helpers";

test("스코프 등록 → 대상 등록 → 스캔 실행 → 결과 확인", async ({ page, request }) => {
  await resetLab(request);
  await login(page);

  await test.step("Settings: 스코프 allow 규칙 등록 (클라이언트 검증 포함)", async () => {
    await nav(page, "Settings");
    const cidr = page.getByLabel("CIDR");
    await cidr.fill("172.30.0.1/24"); // 호스트 비트가 켜진 잘못된 입력
    await page.getByRole("button", { name: "추가" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "호스트 비트" })).toBeVisible();

    await cidr.fill(LAB_SCOPE);
    await page.getByLabel("설명 (선택)").fill("e2e lab");
    await page.getByRole("button", { name: "추가" }).click();
    await expect(page.getByTestId(`scope-row-${LAB_SCOPE}`)).toContainText("allow");
  });

  await test.step("Targets: 스코프 밖 대상은 서버 오류를 보여준다", async () => {
    await nav(page, "Targets");
    await page.getByLabel("IP 또는 CIDR").fill("198.51.100.0/28");
    await page.getByRole("button", { name: "등록" }).click();
    await expect(page.getByTestId("target-server-error")).toContainText("scope_not_allowed");
  });

  await test.step("Targets: 랩 대상 등록", async () => {
    await page.getByLabel("IP 또는 CIDR").fill(LAB_TARGET);
    await expect(page.getByText("8개 주소 · IPv4")).toBeVisible();
    await page.getByLabel("라벨 (선택)").fill("e2e-lab");
    await page.getByLabel("태그 (선택, 쉼표 구분)").fill("lab, e2e");
    await page.getByRole("button", { name: "등록" }).click();
    await expect(page.getByTestId(`target-row-${LAB_TARGET}`)).toContainText("e2e-lab");
  });

  await test.step("quick 프로파일로 스캔 실행 → 상세 화면에서 실시간 진행률", async () => {
    const row = page.getByTestId(`target-row-${LAB_TARGET}`);
    await row.getByLabel(`${LAB_TARGET} 스캔 프로파일`).selectOption("quick");
    await row.getByRole("button", { name: "스캔 실행" }).click();
    await expect(page).toHaveURL(/\/scans\/\d+$/);
    await expect(page.getByTestId("stage-list")).toBeVisible();
    // WebSocket으로 단계 상태가 바뀌는 것을 확인 (scope 단계가 done이 됨)
    await expect(page.locator('[data-stage="scope"][data-status="done"]')).toBeVisible({ timeout: 60_000 });
    // quick 스캔 완료 (랩 기준 약 20초)
    await expect(page.locator('[data-stage="persist"][data-status="done"]')).toBeVisible({ timeout: 4 * 60_000 });
    await expect(page.getByText("완료", { exact: true }).first()).toBeVisible();
    await expect(page.locator('[data-stage="naabu"]')).toContainText("open_ports 4");
    await expect(page.locator('[data-stage="nuclei"][data-status="skipped"]')).toBeVisible();
  });

  await test.step("결과: 자산 → 호스트 상세", async () => {
    await page.getByTestId("view-results").click();
    await expect(page).toHaveURL(/\/assets\?cidr=/);
    await expect(page.getByTestId("host-row-172.30.0.10")).toBeVisible();
    await page.getByTestId("host-row-172.30.0.12").click();
    await expect(page.getByRole("heading", { level: 1, name: "172.30.0.12" })).toBeVisible();
    await expect(page.getByTestId("service-6379")).toContainText("redis");
    await expect(page.getByText("데이터베이스/캐시 서비스가 인터넷에 노출됨")).toBeVisible();

    await page.goto("/assets?cidr=" + encodeURIComponent(LAB_TARGET));
    await page.getByTestId("host-row-172.30.0.10").click();
    await expect(page.getByTestId("cert-443")).toContainText("자체 서명");
    await expect(page.getByText("https://172.30.0.10")).toBeVisible();
  });

  await test.step("결과: Findings 필터 → 증거 보기 → 상태 변경", async () => {
    await nav(page, "Findings");
    await page.getByRole("button", { name: "Critical" }).click();
    await expect(page).toHaveURL(/severity=critical/);
    const row = page.getByTestId("finding-row-exposed-database");
    await expect(row).toBeVisible();
    await row.click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.locator("pre")).toContainText("6379");
    await dialog.getByText("accepted", { exact: true }).click();
    await dialog.getByLabel("메모").fill("e2e: 내부 전용 랩 Redis");
    await dialog.getByRole("button", { name: "상태 저장" }).click();
    await expect(dialog).toBeHidden();
    await expect(row).toContainText("accepted");
    await expect(row).toContainText("e2e: 내부 전용 랩 Redis");
  });

  await test.step("Overview에 결과가 반영된다", async () => {
    await nav(page, "Overview");
    await expect(page.getByTestId("severity-chart")).toBeVisible();
    await expect(page.getByText("위험 Top 10 호스트")).toBeVisible();
  });
});
