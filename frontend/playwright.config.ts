import { defineConfig } from "@playwright/test";

// 실행 중인 docker compose 스택(+ deploy/lab 랩 네트워크)에 대해 돈다. 자세한 방법은 e2e/README.md
export default defineConfig({
  testDir: "./e2e",
  timeout: 5 * 60_000,
  expect: { timeout: 15_000 },
  workers: 1,
  fullyParallel: false,
  reporter: [["list"]],
  use: {
    // OIDC issuer(ASM_WEB_URL)와 같은 출처여야 SSO가 동작한다 (CSP connect-src 'self')
    baseURL: process.env.E2E_BASE_URL ?? "http://localhost:8080",
    viewport: { width: 1440, height: 900 },
    trace: "off",
    screenshot: "only-on-failure",
  },
  projects: [
    { name: "flow", testMatch: /main-flow\.spec\.ts/ },
    { name: "phase3", testMatch: /phase3\.spec\.ts/, dependencies: ["flow"] },
    { name: "phase4", testMatch: /phase4\.spec\.ts/, dependencies: ["phase3"] },
    { name: "phase5", testMatch: /phase5\.spec\.ts/, dependencies: ["phase4"] },
    { name: "screenshots", testMatch: /screenshots\.spec\.ts/, dependencies: ["phase5"] },
  ],
});
