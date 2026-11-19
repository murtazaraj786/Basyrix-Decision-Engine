import { existsSync } from "node:fs";
import { defineConfig, devices } from "@playwright/test";

// This repo's dev sandbox pre-installs Chromium outside Playwright's own
// managed cache to avoid a redundant download; point at it when present.
// Elsewhere (e.g. GitHub Actions), fall back to Playwright's own browser,
// installed via `npx playwright install --with-deps chromium`.
const sandboxChromium = process.env.BASYRIX_CHROMIUM || "/opt/pw-browsers/chromium";
const executablePath = existsSync(sandboxChromium) ? sandboxChromium : undefined;

export default defineConfig({
  testDir: "./test",
  // The dedicated matrix covers PQ Mail across Chromium, Firefox and WebKit in CI.
  testIgnore: process.env.APP_PAGES_CI ? "mail-pqc.spec.ts" : undefined,
  testMatch: process.env.APP_PAGE_SPECS ? JSON.parse(process.env.APP_PAGE_SPECS) ?? undefined : undefined,
  webServer: {
    command: "node ../scripts/test/serve-app.mjs",
    url: "http://127.0.0.1:4173/index.html",
    reuseExistingServer: !process.env.CI,
  },
  use: {
    baseURL: "http://127.0.0.1:4173",
    // In CI keep a trace and a screenshot for any failed test (uploaded by ci.yml), so an
    // intermittent failure can be read after the fact instead of guessed at.
    trace: process.env.CI ? "retain-on-failure" : "off",
    screenshot: process.env.CI ? "only-on-failure" : "off",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        launchOptions: { executablePath },
      },
    },
  ],
});
