import { expect, test } from "@playwright/test";

/**
 * Visual baseline. Deliberately limited to the sign-in page: it is the one
 * screen with no data-dependent content, so a diff means the design changed,
 * not that a test run left different runs lying around.
 *
 * Baselines are rendered per platform; regenerate with
 * `npx playwright test e2e/visual.spec.ts --update-snapshots` when the design
 * changes on purpose.
 */
test("sign-in page matches the baseline", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(page).toHaveScreenshot("sign-in.png", {
    maxDiffPixelRatio: 0.01,
    animations: "disabled",
  });
});

test("an expired browser ticket renders the refusal page", async ({ page }) => {
  await page.goto("/b/expired-ticket-for-visual-baseline/vnc.html");
  await expect(page.getByText("browser session expired")).toBeVisible();
  await expect(page).toHaveScreenshot("browser-expired.png", {
    maxDiffPixelRatio: 0.01,
    animations: "disabled",
  });
});
