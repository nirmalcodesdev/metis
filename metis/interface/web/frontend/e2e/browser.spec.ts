import { expect, test, type Page } from "@playwright/test";

async function openFirstRun(page: Page): Promise<void> {
  const target = `https://browser-${Date.now()}.example.com`;
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await page.locator('a[href^="/scan"]:visible').first().click();
  await page.getByLabel("Target").fill(target);
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 15_000 });
}

test("browser button opens an in-page panel, not a stray tab", async ({ page }) => {
  await openFirstRun(page);

  const button = page.getByRole("button", { name: "Open browser desktop" });
  await button.click();

  const panel = page.getByRole("complementary", { name: "Browser desktop" });
  await expect(panel).toBeVisible();
  // Without Docker there is no published desktop; the panel says so in place.
  await expect(panel.getByRole("status")).toContainText("No desktop yet");

  await panel.getByRole("button", { name: "Close browser desktop" }).click();
  await expect(panel).toHaveCount(0);
});

test("the proxy refuses an unknown ticket", async ({ page }) => {
  await page.goto("/b/definitely-not-a-ticket/vnc.html");
  await expect(page.getByText("browser session expired")).toBeVisible();
});
