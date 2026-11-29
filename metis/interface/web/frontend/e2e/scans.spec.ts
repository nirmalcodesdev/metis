import { expect, test } from "@playwright/test";

import { signIn, startRun } from "./helpers";

test("the scan page lists every scan in detail with finding counts", async ({ page }) => {
  const target = `https://list-${Date.now()}.example.com`;
  await signIn(page);

  await page.locator('a[href="/scan"]:visible').first().click();
  await expect(page.getByRole("heading", { name: "All scans" })).toBeVisible();
  // Wide viewports get the detailed column header row.
  if ((page.viewportSize()?.width ?? 0) >= 768) {
    for (const column of ["Target", "Status", "Findings", "Cost", "Started"]) {
      await expect(page.getByText(column, { exact: true })).toBeVisible();
    }
  }

  // A scan is started directly from the list — no folder dialog first.
  await startRun(page, target, "Detail list smoke");
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 20_000 });

  await page.goto("/scan", { waitUntil: "domcontentloaded" });
  const row = page.locator("a").filter({ hasText: target });
  await expect(row).toBeVisible();
  await expect(row.getByText("0 findings")).toBeVisible();
  await expect(row.getByText("deep", { exact: false })).toBeVisible();
});

test("status filters narrow the scan list", async ({ page }) => {
  const target = `https://filter-${Date.now()}.example.com`;
  await signIn(page);

  await page.locator('a[href="/scan"]:visible').first().click();
  await startRun(page, target);
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 20_000 });

  await page.goto("/scan", { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: /^Active/ }).click();
  await expect(page.locator("a").filter({ hasText: target })).toBeVisible();

  await page.getByRole("button", { name: /^Failed/ }).click();
  await expect(page.locator("a").filter({ hasText: target })).toHaveCount(0);

  await page.getByRole("button", { name: /^All/ }).click();
  await expect(page.locator("a").filter({ hasText: target })).toBeVisible();
});
