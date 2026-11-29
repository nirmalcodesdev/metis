import { expect, test } from "@playwright/test";

import { signIn, startScan } from "./helpers";

const EMAIL = "owner@e2e.local";
const PASSWORD = "metis-e2e-console-2026";

test("rejects a wrong password without leaving the form", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByLabel("Email")).toBeVisible();
});

test("signs in and lists runs", async ({ page }) => {
  await signIn(page);
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent runs" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Summary" })).toBeVisible();
});

test("starts a scan and opens its chat console", async ({ page }) => {
  const target = `https://e2e-${Date.now()}.example.com`;
  await signIn(page);

  await page.locator('a[href^="/scan"]:visible').first().click();
  await startScan(page, target, "Smoke test from the Playwright gate.");

  await expect(page.getByRole("alert")).toHaveCount(0);
  // Starting a scan lands in its console directly.
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 15_000 });

  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/);
  await expect(page.locator("header").first()).toContainText(target);

  // The run console is a chat, not a dashboard: one tree, no agent dropdown.
  await expect(page.locator("select")).toHaveCount(0);
  await expect(page.getByText("To", { exact: true })).toBeVisible();
});

test("reaches the agent tree at any width", async ({ page }) => {
  const target = `https://tree-${Date.now()}.example.com`;
  await signIn(page);
  await page.locator('a[href^="/scan"]:visible').first().click();
  await startScan(page, target);
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 15_000 });

  const tree = page.getByLabel("Agent tree");
  const narrow = (page.viewportSize()?.width ?? 0) < 768;
  if (narrow) {
    // Narrow viewports get a chip row instead of the rail.
    const filter = page.getByRole("group", { name: "Agent filter" });
    await expect(filter).toBeVisible();
    await expect(filter.getByRole("button").first()).toBeVisible();
  } else {
    await expect(tree).toBeVisible();
  }
  await expect(page.locator("select")).toHaveCount(0);
});

test("survives a reload on a deep run URL", async ({ page }) => {
  const target = `https://reload-${Date.now()}.example.com`;
  await signIn(page);
  await page.locator('a[href^="/scan"]:visible').first().click();
  await startScan(page, target);
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 15_000 });
  const url = page.url();
  await page.reload();
  await expect(page).toHaveURL(url);
  await expect(page.locator("header").first()).toContainText(target);
});
