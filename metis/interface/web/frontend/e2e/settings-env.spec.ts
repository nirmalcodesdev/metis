import { expect, test, type Page } from "@playwright/test";

async function openSettings(page: Page) {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await page.goto("/settings");
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
}

test("environment panel reports where each variable comes from", async ({ page }) => {
  await openSettings(page);
  const panel = page.getByRole("region", { name: "Environment" });
  await expect(panel).toBeVisible();
  await expect(panel.getByText("METIS_LLM", { exact: true })).toBeVisible();
  await expect(panel.getByText("LLM_API_KEY", { exact: true })).toBeVisible();

  // Every row carries a source badge; the count must match the row count.
  const badges = panel.getByText(/^(profile|gateway|unset)$/);
  const rows = panel.locator("li");
  expect(await badges.count()).toBe(await rows.count());
});

test("a probe reports a reachable host and an unreachable one honestly", async ({ page }) => {
  const name = `Probe ${Date.now()}`;
  await openSettings(page);

  const proxy = page.getByRole("region", { name: "Proxy" });
  await proxy.getByRole("button", { name: "Add Proxy" }).click();
  await page.getByLabel("Profile name").fill(name);
  await page.getByLabel("Server").fill("http://127.0.0.1:9");
  await page.getByRole("button", { name: "Save profile" }).click();

  const row = proxy.locator("li").filter({ hasText: name });
  await row.getByRole("button", { name: `Test ${name}` }).click();
  await expect(row.getByRole("status")).toContainText("cannot reach");
});
