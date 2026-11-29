import { expect, type Page } from "@playwright/test";

/** Sign in through the SPA (the server-rendered /login page is the legacy path). */
export async function signIn(page: Page) {
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await page.locator("#email").fill("owner@e2e.local");
  await page.locator("#password").fill("metis-e2e-console-2026");
  await page.locator("form button").click();
  // The header only exists once the SPA is signed in.
  await expect(page.getByRole("banner")).toBeVisible({ timeout: 15_000 });
}

/**
 * Open the launch dialog and start a scan directly — there is no folder to
 * file it into. The page must already be on /scan (or the dashboard).
 */
export async function startRun(page: Page, targets: string, notes = "") {
  await page.getByRole("button", { name: "Start scan" }).first().click();
  await fillLaunch(page, targets, notes);
}

/** Fill an already-open launch dialog and submit it. */
export async function fillLaunch(page: Page, targets: string, notes = "") {
  const dialog = page.getByRole("dialog", { name: "Start a scan" });
  await expect(dialog).toBeVisible();
  await dialog.locator("#launch-targets").fill(targets);
  if (notes) await dialog.locator("#launch-notes").fill(notes);
  await dialog.getByRole("button", { name: "Start scan" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}
