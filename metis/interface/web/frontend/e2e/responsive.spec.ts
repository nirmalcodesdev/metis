import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

async function expectNoHorizontalOverflow(page: Page) {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth
  );
  expect(overflow, "page must not scroll horizontally").toBeLessThanOrEqual(1);
}

test("dashboard fits the viewport", async ({ page }) => {
  await signIn(page);
  await expectNoHorizontalOverflow(page);
});

test("run console fits the viewport and keeps the composer reachable", async ({ page }) => {
  const target = `https://fit-${Date.now()}.example.com`;
  await signIn(page);
  await page.locator('a[href^="/scan"]:visible').first().click();
  await page.getByLabel("Target").fill(target);
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 15_000 });

  await expectNoHorizontalOverflow(page);
  await expect(page.getByRole("textbox")).toBeVisible();
});

test("login page is usable at this width", async ({ page }) => {
  await page.goto("/");
  await expectNoHorizontalOverflow(page);
  await expect(page.getByRole("button", { name: "Sign in" })).toBeInViewport();
});
