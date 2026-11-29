import { expect, test } from "@playwright/test";

import { fillLaunch, signIn } from "./helpers";

test("creates an engagement and scopes a scan to it", async ({ page }) => {
  const name = `Acme ${Date.now()}`;
  const target = `https://acme-${Date.now()}.example.com`;

  await signIn(page);

  await page.locator('a[href="/scan"]:visible').first().click();
  await page.getByRole("button", { name: "New engagement" }).first().click();
  await page.getByLabel("Engagement name").fill(name);
  await page.getByLabel("Client").fill("Acme Corp");
  await page.getByRole("button", { name: "Create" }).click();

  const card = page.locator("article").filter({ hasText: name });
  await expect(card).toBeVisible();

  // Starting from the card files the run under that engagement.
  await card.getByRole("button", { name: "Start scan" }).click();
  await fillLaunch(page, target);
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 20_000 });

  // The rail lists it, and the dashboard scopes to it without leaving the page.
  await page.goto("/", { waitUntil: "domcontentloaded" });
  const narrow = (page.viewportSize()?.width ?? 0) < 768;
  if (narrow) {
    await page.getByRole("button", { name: "Open engagements" }).click();
  }
  const rail = narrow
    ? page.getByRole("dialog", { name: "Engagements" })
    : page.getByRole("navigation", { name: "Engagements" });
  await rail.getByRole("link", { name: new RegExp(name) }).click();
  await expect(page.getByRole("heading", { name })).toBeVisible();
  await expect(page.getByRole("link", { name: target })).toBeVisible();
});

test("archives an engagement out of the active list", async ({ page }) => {
  const name = `Retired ${Date.now()}`;
  await signIn(page);

  await page.locator('a[href="/scan"]:visible').first().click();
  await page.getByRole("button", { name: "New engagement" }).first().click();
  await page.getByLabel("Engagement name").fill(name);
  await page.getByRole("button", { name: "Create" }).click();

  const card = page.locator("article").filter({ hasText: name });
  await expect(card).toBeVisible();
  await card.getByRole("button", { name: `Archive ${name}` }).click();
  await expect(page.locator("article").filter({ hasText: name })).toHaveCount(0);

  await page.getByRole("button", { name: "Archived" }).click();
  await expect(page.locator("article").filter({ hasText: name })).toBeVisible();
});
