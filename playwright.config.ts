import { defineConfig, devices } from "@playwright/test";

const appUrl = process.env.E2E_BASE_URL ?? process.env.WEB_ORIGIN ?? "http://localhost:5173";

export default defineConfig({
  testDir: "./evaluation/e2e",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  workers: 1,
  reporter: [["list"], ["json", { outputFile: "evaluation/reports/playwright-results.json" }]],
  timeout: 300_000,
  expect: { timeout: 15_000 },
  use: {
    ...devices["Desktop Chrome"],
    baseURL: appUrl,
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
    reducedMotion: "reduce",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  webServer: [
    {
      command: "pnpm dev",
      url: appUrl,
      reuseExistingServer: !process.env.CI,
      timeout: 120_000,
      stdout: "pipe",
      stderr: "pipe",
    },
  ],
});
