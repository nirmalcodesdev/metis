import { defineConfig, devices } from "@playwright/test";

/**
 * The suite owns its server: global-setup creates a throwaway data directory,
 * seeds the owner account, and boots `metis web` on a private port, so the
 * gate never depends on a console someone started by hand.
 */
export default defineConfig({
  testDir: "./e2e",
  globalSetup: "./e2e/global-setup.ts",
  timeout: 30_000,
  expect: { timeout: 7_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: process.env.METIS_E2E_URL ?? "http://127.0.0.1:8899",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "desktop",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
    },
    {
      name: "mobile",
      use: { ...devices["Pixel 7"] },
    },
  ],
});
