import { expect, test, type Page } from "@playwright/test";

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByLabel("Email").fill("owner@e2e.local");
  await page.getByLabel("Password").fill("metis-e2e-console-2026");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

/** The rail is inline from md up; below that it lives in a drawer. */
async function openRail(page: Page) {
  if ((page.viewportSize()?.width ?? 0) >= 768) {
    const inline = page.getByRole("navigation", { name: "Engagements" });
    await expect(inline).toBeVisible();
    return inline;
  }
  await page.getByRole("button", { name: "Open engagements" }).click();
  const drawer = page.getByRole("dialog", { name: "Engagements" });
  await expect(drawer).toBeVisible();
  return drawer;
}

test("creates an engagement and scopes a scan to it", async ({ page }) => {
  const name = `Acme ${Date.now()}`;
  const target = `https://acme-${Date.now()}.example.com`;

  await signIn(page);
  const rail = await openRail(page);

  await page.getByRole("button", { name: "New engagement" }).click();
  await page.getByLabel("Engagement name").fill(name);
  await page.getByLabel("Client").fill("Acme Corp");
  await page.getByRole("button", { name: "Create" }).click();

  const entry = rail.getByRole("button", { name: new RegExp(`^${name}`) });
  await expect(entry).toBeVisible();
  await entry.click();

  await expect(page.getByRole("heading", { name })).toBeVisible();

  await page.locator('a[href^="/scan"]:visible').first().click();
  await page.getByLabel("Target").fill(target);
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  // The scan page opens the console directly.
  await expect(page).toHaveURL(/\/runs\/[0-9a-f]+$/, { timeout: 15_000 });

  // Back on the dashboard the run is filed under the engagement it came from,
  // and is still visible in the unscoped list.
  await page.goto("/");
  await openRail(page);
  await page.getByRole("button", { name: new RegExp(`^${name}`) }).click();
  await expect(page.getByRole("link", { name: target })).toBeVisible();

  await openRail(page);
  await page.getByRole("button", { name: /All runs/ }).click();
  await expect(page.getByRole("link", { name: target })).toBeVisible();
});

test("archives an engagement out of the active list", async ({ page }) => {
  const name = `Retired ${Date.now()}`;
  await signIn(page);
  const rail = await openRail(page);

  await page.getByRole("button", { name: "New engagement" }).click();
  await page.getByLabel("Engagement name").fill(name);
  await page.getByRole("button", { name: "Create" }).click();
  await expect(rail.getByRole("button", { name: new RegExp(`^${name}`) })).toBeVisible();

  await rail.getByRole("button", { name: `Archive ${name}` }).click();
  await expect(rail.getByText("Archived", { exact: true })).toBeVisible();
  await expect(rail.getByRole("button", { name: new RegExp(`^${name}`) })).toBeVisible();
});
