// Phase 4: AWS 계정 연동. 랩의 moto 서버(가짜 AWS)를 쓴다 (deploy/lab, D-048).
// phase3 다음에 실행된다: 랩 Redis(172.30.0.12:6379)가 스캔에서 열린 상태.
// moto에 EC2 + EIP 172.30.0.12 + SG(6379, 22를 0.0.0.0/0에 개방)를 시드하고 UI로 등록 → 수집 → 상관 분석 → Prowler를 확인한다.
import { expect, test, type APIRequestContext } from "@playwright/test";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { login, nav, TOKEN } from "./helpers";

const WORKER = process.env.E2E_WORKER_CONTAINER ?? "aws-asm-worker-1";
const ACCOUNT = "123456789012";
const OUT = path.resolve(import.meta.dirname, "../../docs/screenshots");
const shot = (name: string) => path.join(OUT, `${name}.png`);
const auth = { Authorization: `Bearer ${TOKEN}` };

test.use({ deviceScaleFactor: 2 });

async function resetAws(request: APIRequestContext) {
  const accounts = await (await request.get("/api/v1/aws/accounts", { headers: auth })).json();
  for (const a of accounts.items) {
    if (a.account_id !== ACCOUNT) continue;
    for (let i = 0; i < 120; i++) {
      const r = await request.delete(`/api/v1/aws/accounts/${a.id}`, { headers: auth });
      if (r.status() !== 409) break;
      await new Promise((res) => setTimeout(res, 5000)); // 이전 실행의 작업이 끝나길 기다린다
    }
  }
  // 자동 등록이 대상을 새로 만드는지 보려고, 이전 실행(또는 수동 등록)으로 남은 EIP 대상을 지운다
  const targets = await (await request.get("/api/v1/targets?limit=500", { headers: auth })).json();
  for (const t of targets.items) if (t.value === "172.30.0.12/32") await request.delete(`/api/v1/targets/${t.id}`, { headers: auth });
}

test("AWS 계정 등록 → 수집 → SG×스캔 상관 분석 → Prowler", async ({ page, request }) => {
  test.setTimeout(20 * 60_000);
  await resetAws(request);
  execFileSync("docker", ["exec", WORKER, "python", "scripts/lab_seed_aws.py"], { stdio: "inherit" });
  await login(page);

  await test.step("계정 등록 (클라이언트 검증 → 등록)", async () => {
    await nav(page, "AWS");
    await page.getByLabel("계정 ID").fill(ACCOUNT);
    await page.getByLabel("이름 (선택)").fill("lab");
    await page.getByLabel("AssumeRole 역할 ARN").fill("arn:aws:iam::999999999999:role/asm-lab");
    await page.getByRole("button", { name: "등록" }).click();
    await expect(page.getByText("역할 ARN의 계정 ID가 위 계정 ID와 다릅니다")).toBeVisible();
    await page.getByLabel("AssumeRole 역할 ARN").fill(`arn:aws:iam::${ACCOUNT}:role/asm-lab`);
    await page.getByRole("button", { name: "생성" }).click();
    await expect(page.getByLabel("ExternalId")).toHaveValue(/^asm-[0-9a-f]{48}$/);
    await page.getByLabel(/대상 리전/).fill("us-east-1");
    await page.getByLabel(/전용 공인 IP 자동 등록/).check();
    await page.getByLabel(/Prowler 점검 사용/).check();
    const externalId = await page.getByLabel("ExternalId").inputValue();
    await page.getByRole("button", { name: "등록" }).click();
    const card = page.getByTestId(`aws-account-${ACCOUNT}`);
    await expect(card).toBeVisible();
    await expect(card).toContainText("연결 미확인");
    await expect(card).not.toContainText(externalId.slice(4)); // 응답·화면에는 가린 값만
  });

  const card = page.getByTestId(`aws-account-${ACCOUNT}`);

  await test.step("연결 확인 (worker가 AssumeRole → GetCallerIdentity)", async () => {
    await card.getByRole("button", { name: "연결 확인" }).click();
    await expect(card.getByTestId("aws-verify-result")).toHaveText("AssumeRole 성공: 계정 ID 일치", { timeout: 60_000 });
    await expect(card).toContainText("연결 확인됨");
  });

  await test.step("지금 수집 → 리소스·자동 등록", async () => {
    await card.getByRole("button", { name: "지금 수집" }).click();
    await expect(card.getByTestId("aws-last-collect")).toContainText("완료", { timeout: 120_000 });
    await expect(card.getByRole("link", { name: /Elastic IP 1/ })).toBeVisible();
    await expect(card.getByRole("link", { name: /EC2 1/ })).toBeVisible();
    await card.getByRole("link", { name: /Elastic IP 1/ }).click();
    const row = page.getByTestId("aws-resource-eip");
    await expect(row).toContainText("172.30.0.12");
    await expect(row).toContainText("전용");
    await page.screenshot({ path: shot("15-aws"), fullPage: true });

    // 자동 등록: 랩은 172.30.0.0/24를 이미 사람이 허용했으므로 스코프는 추가하지 않고 대상만 만든다
    await nav(page, "Targets");
    const target = page.getByTestId("target-row-172.30.0.12/32");
    await expect(target).toContainText("aws");
    await expect(target).toContainText(ACCOUNT);
  });

  await test.step("Assets: AWS 필터·배지, 상세의 확인된/잠재 노출", async () => {
    await page.goto("/assets?aws=true");
    const host = page.getByTestId("host-row-172.30.0.12");
    await expect(host.getByTestId("aws-cell")).toContainText("AWS lab");
    await expect(page.getByTestId("host-row-172.30.0.10")).toHaveCount(0);
    await host.click();
    await expect(page.getByTestId("host-aws-ec2_instance")).toContainText("lab-redis");
    await expect(page.getByTestId("host-aws-ec2_instance")).toContainText("env=lab");
    await expect(page.getByTestId("exposure-6379")).toContainText("확인된 노출");
    await expect(page.getByTestId("exposure-22")).toContainText("잠재 노출");
    await page.screenshot({ path: shot("16-asset-aws"), fullPage: true });
  });

  await test.step("Prowler 실행 → Findings(source=prowler)에 리소스 단위로 통합", async () => {
    await nav(page, "AWS");
    await card.getByRole("button", { name: "Prowler 실행" }).click();
    await expect(card.getByTestId("aws-last-prowler")).toContainText("완료", { timeout: 15 * 60_000 });
    await expect(card.getByTestId("aws-last-prowler")).toContainText(/FAIL \d+/);
    await page.goto("/findings?source=prowler");
    await expect(page.locator('[data-testid^="finding-row-"]').first()).toBeVisible();
    await page.goto("/findings?source=aws");
    const exposure = page.getByTestId("finding-row-aws-sg-exposure-confirmed");
    await expect(exposure).toContainText("172.30.0.12:6379");
    await page.goto("/findings?source=prowler&sort=ip");
    await page.locator('[data-testid^="finding-row-"]').first().click();
    await expect(page.getByRole("dialog")).toContainText("AWS 리소스");
    await page.screenshot({ path: shot("17-prowler-finding") });
    await page.keyboard.press("Escape");
  });
});
