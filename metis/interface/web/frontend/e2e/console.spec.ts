import { expect, test, type Page } from "@playwright/test";

const EMAIL = "owner@e2e.local";
const PASSWORD = "metis-e2e-console-2026";

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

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
  await expect(page.getByRole("link", { name: "Metis" })).toHaveCount(0);
});

test("starts a scan and opens its chat console", async ({ page }) => {
  const target = `https://e2e-${Date.now()}.example.com`;
  await signIn(page);

  await page.locator('a[href^="/scan"]:visible').first().click();
  await page.getByLabel("Target").fill(target);
  await page.getByLabel("Instructions").fill("Smoke test from the Playwright gate.");
  await page.getByRole("button", { name: "Start scan" }).click();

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
  await page.getByLabel("Target").fill(target);
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 15_000 });

  const tree = page.getByRole("navigation", { name: "Agent tree" });
  const narrow = (page.viewportSize()?.width ?? 0) < 1024;
  if (narrow) {
    // Narrow viewports keep the tree behind a drawer, never a dropdown.
    await page.getByRole("button", { name: "Open agent tree" }).click();
    await expect(page.getByRole("dialog", { name: "Agents" })).toBeVisible();
  }
  await expect(tree).toBeVisible();
  await expect(page.locator("select")).toHaveCount(0);
});

test("survives a reload on a deep run URL", async ({ page }) => {
  const target = `https://reload-${Date.now()}.example.com`;
  await signIn(page);
  await page.locator('a[href^="/scan"]:visible').first().click();
  await page.getByLabel("Target").fill(target);
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 15_000 });
  const url = page.url();
  await page.reload();
  await expect(page).toHaveURL(url);
  await expect(page.locator("header").first()).toContainText(target);
});
