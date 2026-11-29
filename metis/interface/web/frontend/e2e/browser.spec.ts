import { expect, test, type Page } from "@playwright/test";

async function openFirstRun(page: Page): Promise<void> {
  const target = `https://browser-${Date.now()}.example.com`;
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Runs" })).toBeVisible();
  await page.getByLabel("Target").fill(target);
  await page.getByRole("button", { name: "Start scan" }).click();
  await page.getByRole("link", { name: target }).click();
}

test("browser button reports the honest state when no desktop exists", async ({ page }) => {
  await openFirstRun(page);

  const button = page.getByRole("button", { name: "Open browser desktop" });
  await expect(button).toBeVisible();
  await button.click();

  // Without Docker there is no published desktop; the console must say so
  // rather than opening a dead tab.
  await expect(page.getByRole("status")).toContainText("No desktop yet");
});

test("the proxy refuses an unknown ticket", async ({ page }) => {
  await page.goto("/b/definitely-not-a-ticket/vnc.html");
  await expect(page.getByText("browser session expired")).toBeVisible();
});
